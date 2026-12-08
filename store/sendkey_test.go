package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/mox-"
)

func TestSendKeys(t *testing.T) {
	log := pkglog
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close store")
	}()
	defer Switchboard()()

	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}()
	ctx := context.Background()

	for _, name := range []string{"", " app", "app ", "a\x00b", strings.Repeat("x", 65)} {
		if _, _, err := acc.SendKeyCreate(ctx, name); !errors.Is(err, ErrSendKeyName) {
			t.Fatalf("name %q: got %v, want ErrSendKeyName", name, err)
		}
	}

	key, info, err := acc.SendKeyCreate(ctx, "website")
	tcheck(t, err, "create")
	if !IsSendKey(key) || len(key) != len(SendKeyPrefix)+43 {
		t.Fatalf("key %q: want %s and 43 base64url characters", key, SendKeyPrefix)
	}
	if _, _, err := acc.SendKeyCreate(ctx, "website"); !errors.Is(err, ErrSendKeyExists) {
		t.Fatalf("duplicate name: got %v, want ErrSendKeyExists", err)
	}
	key2, _, err := acc.SendKeyCreate(ctx, "alerts")
	tcheck(t, err, "create second")
	if key2 == key {
		t.Fatalf("two keys are the same")
	}

	// Only the hash is stored.
	stored, err := bstore.QueryDB[SendKey](ctx, acc.DB).FilterNonzero(SendKey{Name: "website"}).Get()
	tcheck(t, err, "get stored")
	if strings.Contains(string(stored.Hash), key) || len(stored.Hash) != 32 {
		t.Fatalf("stored hash %x, want the 32-byte sha-256 only", stored.Hash)
	}

	l, err := acc.SendKeys(ctx)
	tcheck(t, err, "list")
	if len(l) != 2 || l[0].Name != "alerts" || l[1].Name != "website" || !l[1].LastUsed.IsZero() {
		t.Fatalf("list %v, want alerts and website, unused", l)
	}

	got, err := acc.SendKeyCheck(ctx, key)
	tcheck(t, err, "check")
	if got.ID != info.ID {
		t.Fatalf("check found key %d, want %d", got.ID, info.ID)
	}
	l, err = acc.SendKeys(ctx)
	tcheck(t, err, "list")
	first := l[1].LastUsed
	if first.IsZero() {
		t.Fatalf("last use not recorded")
	}
	// A second use within a minute doesn't write.
	_, err = acc.SendKeyCheck(ctx, key)
	tcheck(t, err, "check again")
	l, err = acc.SendKeys(ctx)
	tcheck(t, err, "list")
	if !l[1].LastUsed.Equal(first) {
		t.Fatalf("last use updated within a minute: %v, was %v", l[1].LastUsed, first)
	}
	// After a minute it does.
	stored.LastUsed = time.Now().Add(-2 * time.Minute)
	err = acc.DB.Update(ctx, &stored)
	tcheck(t, err, "age last use")
	_, err = acc.SendKeyCheck(ctx, key)
	tcheck(t, err, "check after a minute")
	l, err = acc.SendKeys(ctx)
	tcheck(t, err, "list")
	if time.Since(l[1].LastUsed) > time.Minute {
		t.Fatalf("last use not updated after a minute: %v", l[1].LastUsed)
	}

	for _, bad := range []string{key + "x", key[:len(key)-1], "epsk_", "password", strings.Replace(key, SendKeyPrefix, "", 1)} {
		if _, err := acc.SendKeyCheck(ctx, bad); !errors.Is(err, ErrUnknownCredentials) {
			t.Fatalf("key %q: got %v, want ErrUnknownCredentials", bad, err)
		}
	}

	err = acc.SendKeyRemove(ctx, info.ID)
	tcheck(t, err, "remove")
	if _, err := acc.SendKeyCheck(ctx, key); !errors.Is(err, ErrUnknownCredentials) {
		t.Fatalf("removed key: got %v, want ErrUnknownCredentials", err)
	}
	if err := acc.SendKeyRemove(ctx, info.ID); !errors.Is(err, ErrSendKeyUnknown) {
		t.Fatalf("removing twice: got %v, want ErrSendKeyUnknown", err)
	}
	if _, err := acc.SendKeyCheck(ctx, key2); err != nil {
		t.Fatalf("other key stopped working: %v", err)
	}

	// A password can't look like a send key.
	if err := acc.SetPassword(log, SendKeyPrefix+"longenough"); err == nil {
		t.Fatalf("password starting with %s accepted", SendKeyPrefix)
	}
}
