package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mjl-/bstore"
)

func TestContacts(t *testing.T) {
	db, err := bstore.Open(ctxbg, filepath.Join(t.TempDir(), "contacts.db"), nil, DBTypes...)
	tcheck(t, err, "open db")
	defer db.Close()

	var abID int64
	err = db.Write(ctxbg, func(tx *bstore.Tx) error {
		ab := AddressBook{Href: "default", DisplayName: "Contacts"}
		tcheck(t, AddressBookCreate(tx, &ab), "create address book")
		abID = ab.ID
		if err := AddressBookCreate(tx, &AddressBook{Href: "default"}); err != ErrAddressBookExists {
			t.Fatalf("create again: %v, want ErrAddressBookExists", err)
		}
		if err := AddressBookCreate(tx, &AddressBook{Href: "a/b"}); err != ErrCalendarBadHref {
			t.Fatalf("bad href: %v, want ErrCalendarBadHref", err)
		}

		o, isNew, err := ContactObjectPut(tx, abID, "one.vcf", "uid-1", "BEGIN:VCARD\r\nEND:VCARD\r\n")
		tcheck(t, err, "put")
		if !isNew || o.ETag == "" || o.ModSeq != 2 {
			t.Fatalf("put: new %v, contact %+v", isNew, o)
		}
		o2, isNew, err := ContactObjectPut(tx, abID, "one.vcf", "uid-1", "changed")
		tcheck(t, err, "replace")
		if isNew || o2.ETag == o.ETag || o2.ID != o.ID {
			t.Fatalf("replace: new %v, contact %+v", isNew, o2)
		}
		if _, _, err := ContactObjectPut(tx, abID, "two.vcf", "uid-1", "x"); err != ErrContactUIDConflict {
			t.Fatalf("same uid elsewhere: %v, want ErrContactUIDConflict", err)
		}
		if _, _, err := ContactObjectPut(tx, abID, "big.vcf", "uid-big", string(make([]byte, ContactMaxObjectSize+1))); err != ErrContactTooLarge {
			t.Fatalf("too large: %v", err)
		}
		_, _, err = ContactObjectPut(tx, abID, "two.vcf", "uid-2", "x")
		tcheck(t, err, "put two")
		return nil
	})
	tcheck(t, err, "write")

	err = db.Write(ctxbg, func(tx *bstore.Tx) error {
		changed, deleted, modseq, err := ContactChanges(tx, abID, 0)
		tcheck(t, err, "changes from start")
		if len(changed) != 2 || len(deleted) != 0 {
			t.Fatalf("changes from start: %d changed, %d deleted", len(changed), len(deleted))
		}

		tcheck(t, ContactObjectDelete(tx, abID, "one.vcf"), "delete")
		if _, err := ContactObjectGet(tx, abID, "one.vcf"); err != ErrContactNotFound {
			t.Fatalf("get deleted: %v", err)
		}
		changed, deleted, current, err := ContactChanges(tx, abID, modseq)
		tcheck(t, err, "changes since")
		if len(changed) != 0 || len(deleted) != 1 || deleted[0].Href != "one.vcf" || current != modseq+1 {
			t.Fatalf("changes since %d: %+v %+v %d", modseq, changed, deleted, current)
		}
		if _, _, _, err := ContactChanges(tx, abID, current+1); err != ErrContactSyncToken {
			t.Fatalf("token from the future: %v", err)
		}
		// A deleted contact's UID is free again.
		_, isNew, err := ContactObjectPut(tx, abID, "one.vcf", "uid-1", "again")
		tcheck(t, err, "put again")
		if !isNew {
			t.Fatalf("put over a deleted contact should be new")
		}
		return nil
	})
	tcheck(t, err, "write")

	// Deleted contacts older than the keep period are removed, and a sync from
	// before them must start over.
	err = db.Write(ctxbg, func(tx *bstore.Tx) error {
		tcheck(t, ContactObjectDelete(tx, abID, "two.vcf"), "delete two")
		o, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{AddressBookID: abID, Href: "two.vcf"}).Get()
		tcheck(t, err, "get tombstone")
		o.Modified = time.Now().Add(-ContactTombstoneKeep - time.Hour)
		tcheck(t, tx.Update(&o), "age tombstone")
		tcheck(t, ContactObjectDelete(tx, abID, "one.vcf"), "delete one, pruning two")
		if _, _, _, err := ContactChanges(tx, abID, 1); !errors.Is(err, ErrContactSyncToken) {
			t.Fatalf("sync from before the pruned tombstone: %v", err)
		}

		n, err := bstore.QueryTx[ContactObject](tx).FilterNonzero(ContactObject{Href: "two.vcf"}).Count()
		tcheck(t, err, "count")
		if n != 0 {
			t.Fatalf("old tombstone kept")
		}

		tcheck(t, AddressBookUpdate(tx, "default", "People", "Friends"), "update")
		ab, err := AddressBookGet(tx, "default")
		tcheck(t, err, "get address book")
		if ab.DisplayName != "People" || ab.Description != "Friends" {
			t.Fatalf("after update: %+v", ab)
		}
		return nil
	})
	tcheck(t, err, "write")
}
