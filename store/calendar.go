package store

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/mjl-/bstore"
)

// Calendar is a calendar of an account, served over CalDAV. Its objects are
// CalendarObjects.
type Calendar struct {
	ID int64

	// Href is the calendar's name in its URL, chosen by the client that made it.
	Href        string `bstore:"nonzero,unique"`
	DisplayName string
	Description string
	Color       string    // As #rrggbb or #rrggbbaa, as clients write it.
	Order       string    // Apple's calendar-order: the calendar's place in the client's list.
	Created     time.Time `bstore:"default now"`

	// ModSeq is raised for every change to the calendar or its objects. It is the
	// calendar's sync token.
	ModSeq int64

	// PrunedModSeq is the highest ModSeq of a deleted object no longer kept. A
	// client syncing from before it must start over.
	PrunedModSeq int64
}

// CalendarObject is one calendar object (an event and its exceptions, sharing a
// UID) in a calendar. Deleted objects are kept for a while, so clients syncing
// learn about them.
type CalendarObject struct {
	ID         int64
	CalendarID int64  `bstore:"nonzero,ref Calendar,unique CalendarID+Href,index CalendarID+ModSeq,index CalendarID+UID"`
	Href       string `bstore:"nonzero"` // Name in its URL, ending in .ics by convention.
	UID        string
	Data       string // The iCalendar object, as stored by the client.
	ETag       string
	Modified   time.Time `bstore:"default now"`
	ModSeq     int64

	// Start and End are the UTC times the object spans, for narrowing time-range
	// queries before matching. End is the zero time when the object repeats
	// without end.
	Start time.Time
	End   time.Time

	Deleted bool
}

// Limits on calendars per account, so CalDAV can't fill the disk.
const (
	CalendarMaxObjectSize = 10 * 1024 * 1024
	CalendarMaxCalendars  = 100
	CalendarMaxHrefLen    = 255

	// How long deleted objects are kept for clients to sync.
	CalendarTombstoneKeep = 30 * 24 * time.Hour
)

var (
	ErrCalendarNotFound    = errors.New("calendar not found")
	ErrCalendarExists      = errors.New("calendar already exists")
	ErrCalendarTooMany     = errors.New("too many calendars")
	ErrCalendarBadHref     = errors.New("bad calendar name")
	ErrCalendarObjNotFound = errors.New("calendar object not found")
	ErrCalendarObjTooLarge = errors.New("calendar object too large")
	ErrCalendarUIDConflict = errors.New("another object in the calendar has this uid")
	ErrCalendarSyncToken   = errors.New("sync token no longer valid")
)

// CalendarCheckHref checks a name used in a calendar or object URL: a single
// path segment of printable ASCII, so it needs no escaping rules of its own.
func CalendarCheckHref(href string) error {
	if href == "" || href == "." || href == ".." || len(href) > CalendarMaxHrefLen {
		return ErrCalendarBadHref
	}
	for _, c := range href {
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '%' || c == '?' || c == '#' {
			return ErrCalendarBadHref
		}
	}
	return nil
}

// CalendarList returns the account's calendars, sorted by name in the URL.
func CalendarList(tx *bstore.Tx) ([]Calendar, error) {
	return bstore.QueryTx[Calendar](tx).SortAsc("Href").List()
}

// CalendarGet returns the calendar with the name in its URL, or ErrCalendarNotFound.
func CalendarGet(tx *bstore.Tx, href string) (Calendar, error) {
	c, err := bstore.QueryTx[Calendar](tx).FilterNonzero(Calendar{Href: href}).Get()
	if err == bstore.ErrAbsent {
		return Calendar{}, ErrCalendarNotFound
	}
	return c, err
}

// CalendarCreate adds a calendar.
func CalendarCreate(tx *bstore.Tx, c *Calendar) error {
	if err := CalendarCheckHref(c.Href); err != nil {
		return err
	}
	if _, err := CalendarGet(tx, c.Href); err == nil {
		return ErrCalendarExists
	} else if err != ErrCalendarNotFound {
		return err
	}
	n, err := bstore.QueryTx[Calendar](tx).Count()
	if err != nil {
		return fmt.Errorf("counting calendars: %v", err)
	}
	if n >= CalendarMaxCalendars {
		return ErrCalendarTooMany
	}
	c.ID = 0
	c.ModSeq = 1
	c.PrunedModSeq = 0
	return tx.Insert(c)
}

// CalendarUpdate saves a calendar's name, description, colour and order.
func CalendarUpdate(tx *bstore.Tx, href, displayName, description, color, order string) error {
	c, err := CalendarGet(tx, href)
	if err != nil {
		return err
	}
	c.DisplayName = displayName
	c.Description = description
	c.Color = color
	c.Order = order
	c.ModSeq++
	return tx.Update(&c)
}

// CalendarDelete removes a calendar with all its objects.
func CalendarDelete(tx *bstore.Tx, href string) error {
	c, err := CalendarGet(tx, href)
	if err != nil {
		return err
	}
	if _, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: c.ID}).Delete(); err != nil {
		return fmt.Errorf("removing calendar objects: %v", err)
	}
	return tx.Delete(&c)
}

// CalendarObjectList returns the calendar's objects, without deleted ones.
func CalendarObjectList(tx *bstore.Tx, calendarID int64) ([]CalendarObject, error) {
	return bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calendarID}).FilterEqual("Deleted", false).SortAsc("Href").List()
}

// CalendarObjectsInRange returns the calendar's objects that may overlap start
// to end, for matching against a time-range query. A zero start or end leaves
// that side open.
func CalendarObjectsInRange(tx *bstore.Tx, calendarID int64, start, end time.Time) ([]CalendarObject, error) {
	l, err := CalendarObjectList(tx, calendarID)
	if err != nil {
		return nil, err
	}
	var r []CalendarObject
	for _, o := range l {
		if !end.IsZero() && !o.Start.IsZero() && !o.Start.Before(end) {
			continue
		}
		if !start.IsZero() && !o.End.IsZero() && !o.End.After(start) {
			continue
		}
		r = append(r, o)
	}
	return r, nil
}

// CalendarObjectGet returns the object, or ErrCalendarObjNotFound, also for a
// deleted one.
func CalendarObjectGet(tx *bstore.Tx, calendarID int64, href string) (CalendarObject, error) {
	o, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calendarID, Href: href}).Get()
	if err == bstore.ErrAbsent || err == nil && o.Deleted {
		return CalendarObject{}, ErrCalendarObjNotFound
	}
	return o, err
}

// CalendarETag returns the ETag of an object's data.
func CalendarETag(data string) string {
	h := sha256.Sum256([]byte(data))
	return base64.RawURLEncoding.EncodeToString(h[:18])
}

// CalendarObjectPut adds or replaces an object. The caller has parsed and
// validated data, and checked any If-Match or If-None-Match condition against
// the existing object. It returns the stored object and whether it was new.
func CalendarObjectPut(tx *bstore.Tx, calendarID int64, href, uid, data string, start, end time.Time) (CalendarObject, bool, error) {
	if err := CalendarCheckHref(href); err != nil {
		return CalendarObject{}, false, err
	}
	if len(data) > CalendarMaxObjectSize {
		return CalendarObject{}, false, ErrCalendarObjTooLarge
	}
	if uid == "" {
		return CalendarObject{}, false, errors.New("calendar object without uid")
	}
	c := Calendar{ID: calendarID}
	if err := tx.Get(&c); err == bstore.ErrAbsent {
		return CalendarObject{}, false, ErrCalendarNotFound
	} else if err != nil {
		return CalendarObject{}, false, err
	}

	// RFC 4791 section 5.3.2.1: a UID is used by one object per calendar.
	others, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calendarID, UID: uid}).FilterEqual("Deleted", false).List()
	if err != nil {
		return CalendarObject{}, false, err
	}
	for _, o := range others {
		if o.Href != href {
			return CalendarObject{}, false, ErrCalendarUIDConflict
		}
	}

	c.ModSeq++
	if err := tx.Update(&c); err != nil {
		return CalendarObject{}, false, err
	}

	o, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calendarID, Href: href}).Get()
	isNew := err == bstore.ErrAbsent || err == nil && o.Deleted
	if err != nil && err != bstore.ErrAbsent {
		return CalendarObject{}, false, err
	}
	o.CalendarID = calendarID
	o.Href = href
	o.UID = uid
	o.Data = data
	o.ETag = CalendarETag(data)
	o.Modified = time.Now()
	o.ModSeq = c.ModSeq
	o.Start = start.UTC()
	o.End = end.UTC()
	o.Deleted = false
	if o.ID == 0 {
		err = tx.Insert(&o)
	} else {
		err = tx.Update(&o)
	}
	return o, isNew, err
}

// CalendarObjectDelete marks an object deleted, so clients syncing learn about
// it, and removes deleted objects past CalendarTombstoneKeep.
func CalendarObjectDelete(tx *bstore.Tx, calendarID int64, href string) error {
	o, err := CalendarObjectGet(tx, calendarID, href)
	if err != nil {
		return err
	}
	c := Calendar{ID: calendarID}
	if err := tx.Get(&c); err != nil {
		return err
	}
	c.ModSeq++

	old, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calendarID}).FilterEqual("Deleted", true).FilterLess("Modified", time.Now().Add(-CalendarTombstoneKeep)).List()
	if err != nil {
		return err
	}
	for _, t := range old {
		c.PrunedModSeq = max(c.PrunedModSeq, t.ModSeq)
		if err := tx.Delete(&t); err != nil {
			return err
		}
	}
	if err := tx.Update(&c); err != nil {
		return err
	}

	o.Data = ""
	o.Deleted = true
	o.Modified = time.Now()
	o.ModSeq = c.ModSeq
	return tx.Update(&o)
}

// CalendarChanges returns the objects changed and deleted after modseq, and
// the calendar's current modseq. A modseq of 0 returns every object. It
// returns ErrCalendarSyncToken when changes from modseq are no longer kept.
func CalendarChanges(tx *bstore.Tx, calendarID int64, modseq int64) (changed, deleted []CalendarObject, current int64, err error) {
	c := Calendar{ID: calendarID}
	if err := tx.Get(&c); err == bstore.ErrAbsent {
		return nil, nil, 0, ErrCalendarNotFound
	} else if err != nil {
		return nil, nil, 0, err
	}
	if modseq > c.ModSeq || modseq != 0 && modseq < c.PrunedModSeq {
		return nil, nil, 0, ErrCalendarSyncToken
	}
	l, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calendarID}).FilterGreater("ModSeq", modseq).SortAsc("ModSeq").List()
	if err != nil {
		return nil, nil, 0, err
	}
	for _, o := range l {
		if o.Deleted {
			if modseq != 0 {
				deleted = append(deleted, o)
			}
		} else {
			changed = append(changed, o)
		}
	}
	return changed, deleted, c.ModSeq, nil
}
