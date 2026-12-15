package store

import (
	"errors"
	"fmt"
	"time"

	"github.com/mjl-/bstore"
)

// AddressBook is an address book of an account, served over CardDAV. Its
// contacts are ContactObjects.
type AddressBook struct {
	ID int64

	// Href is the address book's name in its URL.
	Href        string `bstore:"nonzero,unique"`
	DisplayName string
	Description string
	Created     time.Time `bstore:"default now"`

	// ModSeq is raised for every change to the address book or its contacts. It
	// is the address book's sync token.
	ModSeq int64

	// PrunedModSeq is the highest ModSeq of a deleted contact no longer kept. A
	// client syncing from before it must start over.
	PrunedModSeq int64
}

// ContactObject is one contact (a vCard) in an address book. Deleted contacts
// are kept for a while, so clients syncing learn about them.
type ContactObject struct {
	ID            int64
	AddressBookID int64  `bstore:"nonzero,ref AddressBook,unique AddressBookID+Href,index AddressBookID+ModSeq,index AddressBookID+UID"`
	Href          string `bstore:"nonzero"` // Name in its URL, ending in .vcf by convention.
	UID           string
	Data          string // The vCard, as stored by the client.
	ETag          string
	Modified      time.Time `bstore:"default now"`
	ModSeq        int64
	Deleted       bool
}

// Limits on address books per account, as for calendars.
const (
	ContactMaxObjectSize  = CalendarMaxObjectSize
	ContactMaxAddressBook = CalendarMaxCalendars
	ContactTombstoneKeep  = CalendarTombstoneKeep
)

var (
	ErrAddressBookNotFound = errors.New("address book not found")
	ErrAddressBookExists   = errors.New("address book already exists")
	ErrAddressBookTooMany  = errors.New("too many address books")
	ErrContactNotFound     = errors.New("contact not found")
	ErrContactTooLarge     = errors.New("contact too large")
	ErrContactUIDConflict  = errors.New("another contact in the address book has this uid")
	ErrContactSyncToken    = errors.New("sync token no longer valid")
)

// AddressBookList returns the account's address books, sorted by name in the URL.
func AddressBookList(tx *bstore.Tx) ([]AddressBook, error) {
	return bstore.QueryTx[AddressBook](tx).SortAsc("Href").List()
}

// AddressBookGet returns the address book with the name in its URL, or ErrAddressBookNotFound.
func AddressBookGet(tx *bstore.Tx, href string) (AddressBook, error) {
	ab, err := bstore.QueryTx[AddressBook](tx).FilterNonzero(AddressBook{Href: href}).Get()
	if err == bstore.ErrAbsent {
		return AddressBook{}, ErrAddressBookNotFound
	}
	return ab, err
}

// AddressBookCreate adds an address book. Its href follows CalendarCheckHref.
func AddressBookCreate(tx *bstore.Tx, ab *AddressBook) error {
	if err := CalendarCheckHref(ab.Href); err != nil {
		return err
	}
	if _, err := AddressBookGet(tx, ab.Href); err == nil {
		return ErrAddressBookExists
	} else if err != ErrAddressBookNotFound {
		return err
	}
	n, err := bstore.QueryTx[AddressBook](tx).Count()
	if err != nil {
		return fmt.Errorf("counting address books: %v", err)
	}
	if n >= ContactMaxAddressBook {
		return ErrAddressBookTooMany
	}
	ab.ID = 0
	ab.ModSeq = 1
	ab.PrunedModSeq = 0
	return tx.Insert(ab)
}

// AddressBookUpdate saves an address book's name and description.
func AddressBookUpdate(tx *bstore.Tx, href, displayName, description string) error {
	ab, err := AddressBookGet(tx, href)
	if err != nil {
		return err
	}
	ab.DisplayName = displayName
	ab.Description = description
	ab.ModSeq++
	return tx.Update(&ab)
}

// ContactObjectList returns the address book's contacts, without deleted ones.
func ContactObjectList(tx *bstore.Tx, addressBookID int64) ([]ContactObject, error) {
	return bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: addressBookID}).FilterEqual("Deleted", false).SortAsc("Href").List()
}

// ContactObjectGet returns the contact, or ErrContactNotFound, also for a
// deleted one.
func ContactObjectGet(tx *bstore.Tx, addressBookID int64, href string) (ContactObject, error) {
	o, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: addressBookID, Href: href}).Get()
	if err == bstore.ErrAbsent || err == nil && o.Deleted {
		return ContactObject{}, ErrContactNotFound
	}
	return o, err
}

// ContactObjectPut adds or replaces a contact. The caller has parsed and
// validated data, and checked any If-Match or If-None-Match condition against
// the existing contact. It returns the stored contact and whether it was new.
func ContactObjectPut(tx *bstore.Tx, addressBookID int64, href, uid, data string) (ContactObject, bool, error) {
	if err := CalendarCheckHref(href); err != nil {
		return ContactObject{}, false, err
	}
	if len(data) > ContactMaxObjectSize {
		return ContactObject{}, false, ErrContactTooLarge
	}
	if uid == "" {
		return ContactObject{}, false, errors.New("contact without uid")
	}
	ab := AddressBook{ID: addressBookID}
	if err := tx.Get(&ab); err == bstore.ErrAbsent {
		return ContactObject{}, false, ErrAddressBookNotFound
	} else if err != nil {
		return ContactObject{}, false, err
	}

	// RFC 6352 section 6.3.2.1: a UID is used by one contact per address book.
	others, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: addressBookID, UID: uid}).FilterEqual("Deleted", false).List()
	if err != nil {
		return ContactObject{}, false, err
	}
	for _, o := range others {
		if o.Href != href {
			return ContactObject{}, false, ErrContactUIDConflict
		}
	}

	ab.ModSeq++
	if err := tx.Update(&ab); err != nil {
		return ContactObject{}, false, err
	}

	o, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: addressBookID, Href: href}).Get()
	isNew := err == bstore.ErrAbsent || err == nil && o.Deleted
	if err != nil && err != bstore.ErrAbsent {
		return ContactObject{}, false, err
	}
	o.AddressBookID = addressBookID
	o.Href = href
	o.UID = uid
	o.Data = data
	o.ETag = CalendarETag(data)
	o.Modified = time.Now()
	o.ModSeq = ab.ModSeq
	o.Deleted = false
	if o.ID == 0 {
		err = tx.Insert(&o)
	} else {
		err = tx.Update(&o)
	}
	return o, isNew, err
}

// ContactObjectDelete marks a contact deleted, so clients syncing learn about
// it, and removes deleted contacts past ContactTombstoneKeep.
func ContactObjectDelete(tx *bstore.Tx, addressBookID int64, href string) error {
	o, err := ContactObjectGet(tx, addressBookID, href)
	if err != nil {
		return err
	}
	ab := AddressBook{ID: addressBookID}
	if err := tx.Get(&ab); err != nil {
		return err
	}
	ab.ModSeq++

	old, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: addressBookID}).FilterEqual("Deleted", true).FilterLess("Modified", time.Now().Add(-ContactTombstoneKeep)).List()
	if err != nil {
		return err
	}
	for _, t := range old {
		ab.PrunedModSeq = max(ab.PrunedModSeq, t.ModSeq)
		if err := tx.Delete(&t); err != nil {
			return err
		}
	}
	if err := tx.Update(&ab); err != nil {
		return err
	}

	o.Data = ""
	o.Deleted = true
	o.Modified = time.Now()
	o.ModSeq = ab.ModSeq
	return tx.Update(&o)
}

// ContactChanges returns the contacts changed and deleted after modseq, and
// the address book's current modseq. A modseq of 0 returns every contact. It
// returns ErrContactSyncToken when changes from modseq are no longer kept.
func ContactChanges(tx *bstore.Tx, addressBookID int64, modseq int64) (changed, deleted []ContactObject, current int64, err error) {
	ab := AddressBook{ID: addressBookID}
	if err := tx.Get(&ab); err == bstore.ErrAbsent {
		return nil, nil, 0, ErrAddressBookNotFound
	} else if err != nil {
		return nil, nil, 0, err
	}
	if modseq > ab.ModSeq || modseq != 0 && modseq < ab.PrunedModSeq {
		return nil, nil, 0, ErrContactSyncToken
	}
	l, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: addressBookID}).FilterGreater("ModSeq", modseq).SortAsc("ModSeq").List()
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
	return changed, deleted, ab.ModSeq, nil
}
