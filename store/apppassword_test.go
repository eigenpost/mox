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

func TestAppPasswords(t *testing.T) {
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

	err = acc.SetPassword(log, "testtest")
	tcheck(t, err, "set password")

	for _, name := range []string{"", " phone", "phone ", "a\x00b", strings.Repeat("x", 65)} {
		if _, _, err := AppPasswordCreate(ctx, "mjl", name, AppPasswordMail); !errors.Is(err, ErrAppPasswordName) {
			t.Fatalf("name %q: got %v, want ErrAppPasswordName", name, err)
		}
	}
	for _, scope := range []AppPasswordScope{"", "Mail", "all"} {
		if _, _, err := AppPasswordCreate(ctx, "mjl", "phone", scope); !errors.Is(err, ErrAppPasswordScope) {
			t.Fatalf("scope %q: got %v, want ErrAppPasswordScope", scope, err)
		}
	}

	mail, mailInfo, err := AppPasswordCreate(ctx, "mjl", "phone", AppPasswordMail)
	tcheck(t, err, "create")
	if !IsAppPassword(mail) || len(mail) != len(AppPasswordPrefix)+43 {
		t.Fatalf("app password %q: want %s and 43 base64url characters", mail, AppPasswordPrefix)
	}
	if _, _, err := AppPasswordCreate(ctx, "mjl", "phone", AppPasswordCalendar); !errors.Is(err, ErrAppPasswordExists) {
		t.Fatalf("duplicate name: got %v, want ErrAppPasswordExists", err)
	}
	// Names are unique per account only.
	_, other, err := AppPasswordCreate(ctx, "other", "phone", AppPasswordMail)
	tcheck(t, err, "create for other account")
	cal, _, err := AppPasswordCreate(ctx, "mjl", "tablet", AppPasswordCalendar)
	tcheck(t, err, "create calendar")
	both, _, err := AppPasswordCreate(ctx, "mjl", "laptop", AppPasswordBoth)
	tcheck(t, err, "create both")

	// Only the hash is stored.
	stored, err := bstore.QueryDB[AppPassword](ctx, AuthDB).FilterNonzero(AppPassword{AccountName: "mjl", Name: "phone"}).Get()
	tcheck(t, err, "get stored")
	if strings.Contains(string(stored.Hash), mail) || len(stored.Hash) != 32 {
		t.Fatalf("stored hash %x, want the 32-byte sha-256 only", stored.Hash)
	}

	l, err := AppPasswords(ctx, "mjl")
	tcheck(t, err, "list")
	if len(l) != 3 || l[0].Name != "phone" || l[1].Name != "tablet" || l[2].Name != "laptop" || l[0].LastUsed != nil {
		t.Fatalf("list %v, want phone, tablet, laptop, oldest first, unused", l)
	}

	// Scopes.
	check := func(value string, need AppPasswordScope, ok bool) {
		t.Helper()
		_, err := AppPasswordCheck(ctx, "mjl", value, need, "192.0.2.1")
		if ok && err != nil || !ok && !errors.Is(err, ErrUnknownCredentials) {
			t.Fatalf("check %s for %s: got %v, want ok %v", value[:8], need, err, ok)
		}
	}
	check(mail, AppPasswordMail, true)
	check(mail, AppPasswordCalendar, false)
	check(cal, AppPasswordCalendar, true)
	check(cal, AppPasswordMail, false)
	check(both, AppPasswordMail, true)
	check(both, AppPasswordCalendar, true)

	// Of another account.
	if _, err := AppPasswordCheck(ctx, "other", mail, AppPasswordMail, ""); !errors.Is(err, ErrUnknownCredentials) {
		t.Fatalf("app password of other account: got %v", err)
	}

	// Last use and address recorded, at most once a minute.
	l, err = AppPasswords(ctx, "mjl")
	tcheck(t, err, "list")
	if l[0].LastUsed == nil || l[0].LastAddress != "192.0.2.1" {
		t.Fatalf("last use not recorded: %v", l[0])
	}
	first := *l[0].LastUsed
	_, err = AppPasswordCheck(ctx, "mjl", mail, AppPasswordMail, "192.0.2.2")
	tcheck(t, err, "check again")
	l, err = AppPasswords(ctx, "mjl")
	tcheck(t, err, "list")
	if !l[0].LastUsed.Equal(first) || l[0].LastAddress != "192.0.2.1" {
		t.Fatalf("last use updated within a minute: %v", l[0])
	}
	stored, err = bstore.QueryDB[AppPassword](ctx, AuthDB).FilterNonzero(AppPassword{ID: mailInfo.ID}).Get()
	tcheck(t, err, "get stored")
	stored.LastUsed = time.Now().Add(-2 * time.Minute)
	err = AuthDB.Update(ctx, &stored)
	tcheck(t, err, "age last use")
	_, err = AppPasswordCheck(ctx, "mjl", mail, AppPasswordMail, "192.0.2.2")
	tcheck(t, err, "check after a minute")
	l, err = AppPasswords(ctx, "mjl")
	tcheck(t, err, "list")
	if time.Since(*l[0].LastUsed) > time.Minute || l[0].LastAddress != "192.0.2.2" {
		t.Fatalf("last use not updated after a minute: %v", l[0])
	}

	// The prefix is exact, and a value is only checked as an app password.
	for _, bad := range []string{mail + "x", mail[:len(mail)-1], "epap_", "testtest", "EPAP_" + mail[len(AppPasswordPrefix):], strings.Replace(mail, AppPasswordPrefix, "", 1)} {
		if _, err := AppPasswordCheck(ctx, "mjl", bad, AppPasswordMail, ""); !errors.Is(err, ErrUnknownCredentials) {
			t.Fatalf("value %q: got %v, want ErrUnknownCredentials", bad, err)
		}
	}

	// Signing in: an app password is never a password, the password never an app password.
	a, _, ap, err := OpenEmailAppPassword(ctx, log, "other@mox.example", mail, AppPasswordMail, "")
	tcheck(t, err, "open with app password and another address of the account")
	if ap.Name != "phone" {
		t.Fatalf("app password %v", ap)
	}
	err = a.Close()
	tcheck(t, err, "close")
	if _, _, _, err := OpenEmailAppPassword(ctx, log, "mjl@mox.example", "testtest", AppPasswordMail, ""); !errors.Is(err, ErrUnknownCredentials) {
		t.Fatalf("password as app password: got %v", err)
	}
	if _, _, err := OpenEmailAuth(log, "mjl@mox.example", mail, false); !errors.Is(err, ErrUnknownCredentials) {
		t.Fatalf("app password as password: got %v", err)
	}
	// A password can't look like an app password, but with other case it is an ordinary password.
	if err := acc.SetPassword(log, AppPasswordPrefix+"longenough"); err == nil {
		t.Fatalf("password starting with %s accepted", AppPasswordPrefix)
	}

	// Removal of one, and of another account's id.
	if err := AppPasswordRemove(ctx, "mjl", other.ID); !errors.Is(err, ErrAppPasswordUnknown) {
		t.Fatalf("removing other account's app password: got %v", err)
	}
	err = AppPasswordRemove(ctx, "mjl", mailInfo.ID)
	tcheck(t, err, "remove")
	check(mail, AppPasswordMail, false)
	if err := AppPasswordRemove(ctx, "mjl", mailInfo.ID); !errors.Is(err, ErrAppPasswordUnknown) {
		t.Fatalf("removing twice: got %v", err)
	}
	check(both, AppPasswordMail, true)

	// A password change removes all of the account's, and only the account's.
	err = acc.SetPassword(log, "EPAP_longenough")
	tcheck(t, err, "set password with prefix in other case")
	l, err = AppPasswords(ctx, "mjl")
	tcheck(t, err, "list")
	if len(l) != 0 {
		t.Fatalf("app passwords left after password change: %v", l)
	}
	check(both, AppPasswordMail, false)
	l, err = AppPasswords(ctx, "other")
	tcheck(t, err, "list other")
	if len(l) != 1 {
		t.Fatalf("other account's app passwords: %v", l)
	}
	a, _, err = OpenEmailAuth(log, "mjl@mox.example", "EPAP_longenough", false)
	tcheck(t, err, "sign in with password in other case")
	err = a.Close()
	tcheck(t, err, "close")

	n, err := AppPasswordsRemoveAccount(ctx, log, "other")
	tcheck(t, err, "remove account's")
	if n != 1 {
		t.Fatalf("removed %d, want 1", n)
	}
}
