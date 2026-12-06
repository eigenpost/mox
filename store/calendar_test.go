package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mjl-/bstore"
)

func TestCalendar(t *testing.T) {
	db, err := bstore.Open(ctxbg, filepath.Join(t.TempDir(), "cal.db"), nil, DBTypes...)
	tcheck(t, err, "open db")
	defer db.Close()

	day := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	var calID int64
	err = db.Write(ctxbg, func(tx *bstore.Tx) error {
		c := Calendar{Href: "work", DisplayName: "Work", Color: "#3b82f6"}
		tcheck(t, CalendarCreate(tx, &c), "create calendar")
		calID = c.ID
		if err := CalendarCreate(tx, &Calendar{Href: "work"}); err != ErrCalendarExists {
			t.Fatalf("create again: %v, want ErrCalendarExists", err)
		}
		for _, href := range []string{"", "a/b", "a b", "..", "a%2f"} {
			if err := CalendarCreate(tx, &Calendar{Href: href}); err != ErrCalendarBadHref {
				t.Fatalf("create %q: %v, want ErrCalendarBadHref", href, err)
			}
		}

		o, isNew, err := CalendarObjectPut(tx, calID, "one.ics", "uid-1", "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", day, day.Add(time.Hour))
		tcheck(t, err, "put")
		if !isNew || o.ETag == "" || o.ModSeq != 2 {
			t.Fatalf("put: new %v, object %+v", isNew, o)
		}
		o2, isNew, err := CalendarObjectPut(tx, calID, "one.ics", "uid-1", "changed", day, day.Add(time.Hour))
		tcheck(t, err, "replace")
		if isNew || o2.ETag == o.ETag || o2.ID != o.ID {
			t.Fatalf("replace: new %v, object %+v", isNew, o2)
		}
		if _, _, err := CalendarObjectPut(tx, calID, "two.ics", "uid-1", "x", day, day); err != ErrCalendarUIDConflict {
			t.Fatalf("same uid elsewhere: %v, want ErrCalendarUIDConflict", err)
		}
		_, _, err = CalendarObjectPut(tx, calID, "two.ics", "uid-2", "x", day.Add(48*time.Hour), time.Time{})
		tcheck(t, err, "put repeating")
		return nil
	})
	tcheck(t, err, "write")

	err = db.Write(ctxbg, func(tx *bstore.Tx) error {
		// Ranges: one.ics spans an hour on day, two.ics repeats from two days later.
		in, err := CalendarObjectsInRange(tx, calID, day.Add(-time.Hour), day.Add(2*time.Hour))
		tcheck(t, err, "range")
		if len(in) != 1 || in[0].Href != "one.ics" {
			t.Fatalf("range around day: %+v", in)
		}
		in, err = CalendarObjectsInRange(tx, calID, day.Add(100*24*time.Hour), day.Add(101*24*time.Hour))
		tcheck(t, err, "range later")
		if len(in) != 1 || in[0].Href != "two.ics" {
			t.Fatalf("range later: %+v", in)
		}

		changed, deleted, modseq, err := CalendarChanges(tx, calID, 0)
		tcheck(t, err, "changes from start")
		if len(changed) != 2 || len(deleted) != 0 {
			t.Fatalf("changes from start: %d changed, %d deleted", len(changed), len(deleted))
		}

		tcheck(t, CalendarObjectDelete(tx, calID, "one.ics"), "delete")
		if _, err := CalendarObjectGet(tx, calID, "one.ics"); err != ErrCalendarObjNotFound {
			t.Fatalf("get deleted: %v", err)
		}
		changed, deleted, current, err := CalendarChanges(tx, calID, modseq)
		tcheck(t, err, "changes since")
		if len(changed) != 0 || len(deleted) != 1 || deleted[0].Href != "one.ics" || current != modseq+1 {
			t.Fatalf("changes since %d: %+v %+v %d", modseq, changed, deleted, current)
		}
		if _, _, _, err := CalendarChanges(tx, calID, current+1); err != ErrCalendarSyncToken {
			t.Fatalf("token from the future: %v", err)
		}

		// A put of a deleted object's href brings it back as new.
		_, isNew, err := CalendarObjectPut(tx, calID, "one.ics", "uid-1", "again", day, day)
		tcheck(t, err, "put again")
		if !isNew {
			t.Fatalf("put over a deleted object should be new")
		}
		return nil
	})
	tcheck(t, err, "write")

	// Deleted objects older than the keep period are removed, and a sync from
	// before them must start over.
	err = db.Write(ctxbg, func(tx *bstore.Tx) error {
		tcheck(t, CalendarObjectDelete(tx, calID, "two.ics"), "delete two")
		o, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{CalendarID: calID, Href: "two.ics"}).Get()
		tcheck(t, err, "get tombstone")
		o.Modified = time.Now().Add(-CalendarTombstoneKeep - time.Hour)
		tcheck(t, tx.Update(&o), "age tombstone")
		tcheck(t, CalendarObjectDelete(tx, calID, "one.ics"), "delete one, pruning two")
		if _, _, _, err := CalendarChanges(tx, calID, 1); !errors.Is(err, ErrCalendarSyncToken) {
			t.Fatalf("sync from before the pruned tombstone: %v", err)
		}
		n, err := bstore.QueryTx[CalendarObject](tx).FilterNonzero(CalendarObject{Href: "two.ics"}).Count()
		tcheck(t, err, "count")
		if n != 0 {
			t.Fatalf("old tombstone kept")
		}

		tcheck(t, CalendarUpdate(tx, "work", "Office", "", "#ff0000", "2"), "update")
		tcheck(t, CalendarDelete(tx, "work"), "delete calendar")
		n, err = bstore.QueryTx[CalendarObject](tx).Count()
		tcheck(t, err, "count objects")
		if n != 0 {
			t.Fatalf("objects kept after calendar delete: %d", n)
		}
		return nil
	})
	tcheck(t, err, "write")
}
