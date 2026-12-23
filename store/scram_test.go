package store

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/scram"
)

// The password, send keys and app passwords of an account all sign in with SCRAM,
// though the server sends one salt before it knows which of them the client has.
func TestSCRAMCredentials(t *testing.T) {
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

	// signIn returns "password", or the name of the app password or send key.
	signIn := func(h func() hash.Hash, secret string, sendKeys bool) (string, error) {
		t.Helper()
		sc := scram.NewClient(h, "mjl@mox.example", "", false, nil)
		c0, err := sc.ClientFirst()
		tcheck(t, err, "client first")
		ss, err := scram.NewServer(h, []byte(c0), nil, false)
		tcheck(t, err, "new server")
		creds, iterations, salt, err := acc.SCRAMCredentials(ctx, h, sendKeys)
		if err != nil {
			return "", err
		} else if len(creds) == 0 {
			return "", errors.New("scram not possible")
		}
		s1, err := ss.ServerFirst(iterations, salt)
		tcheck(t, err, "server first")
		c2, err := sc.ServerFirst([]byte(s1), secret)
		tcheck(t, err, "client final")
		cred, s3, err := acc.SCRAMFinish(ctx, ss, []byte(c2), creds, "192.0.2.1")
		if err != nil {
			if cerr := sc.ServerFinal([]byte(s3)); cerr == nil {
				t.Fatalf("client accepts server final %q of a failed sign-in", s3)
			}
			return "", err
		}
		tcheck(t, sc.ServerFinal([]byte(s3)), "server final")
		if cred.SendKey != nil {
			return cred.SendKey.Name, nil
		} else if cred.AppPassword != nil {
			return cred.AppPassword.Name, nil
		}
		return "password", nil
	}
	check := func(secret string, sendKeys bool, exp string, expErr error) {
		t.Helper()
		for _, h := range []func() hash.Hash{sha1.New, sha256.New} {
			got, err := signIn(h, secret, sendKeys)
			if got != exp || !errors.Is(err, expErr) {
				t.Fatalf("size %d: got %q, %v, want %q, %v", h().Size(), got, err, exp, expErr)
			}
		}
	}

	// No credentials at all. And none given to finish with is never a sign-in.
	check("testtest", true, "", ErrUnknownCredentials)
	sc := scram.NewClient(sha256.New, "mjl@mox.example", "", false, nil)
	c0, err := sc.ClientFirst()
	tcheck(t, err, "client first")
	ss, err := scram.NewServer(sha256.New, []byte(c0), nil, false)
	tcheck(t, err, "new server")
	if _, _, err := acc.SCRAMFinish(ctx, ss, nil, nil, ""); !errors.Is(err, scram.ErrInvalidProof) {
		t.Fatalf("finish without credentials: got %v, want ErrInvalidProof", err)
	}

	// A send key without a password, as for a system account.
	website, websiteInfo, err := acc.SendKeyCreate(ctx, "website")
	tcheck(t, err, "create send key")
	check(website, true, "website", nil)
	check(website+"x", true, "", scram.ErrInvalidProof)

	// A first password, and changing it, leaves the send key working.
	tcheck(t, acc.SetPassword(log, "testtest"), "set password")
	check(website, true, "website", nil)
	tcheck(t, acc.SetPassword(log, "testtest2"), "change password")
	alerts, _, err := acc.SendKeyCreate(ctx, "alerts")
	tcheck(t, err, "create send key")
	phone, phoneInfo, err := AppPasswordCreate(ctx, "mjl", "phone", AppPasswordMail)
	tcheck(t, err, "create app password")
	laptop, _, err := AppPasswordCreate(ctx, "mjl", "laptop", AppPasswordBoth)
	tcheck(t, err, "create app password")
	tablet, _, err := AppPasswordCreate(ctx, "mjl", "tablet", AppPasswordCalendar)
	tcheck(t, err, "create app password")
	other, _, err := AppPasswordCreate(ctx, "other", "phone", AppPasswordMail)
	tcheck(t, err, "create app password of other account")

	check("testtest", true, "", scram.ErrInvalidProof)
	check("testtest2", true, "password", nil)
	check(website, true, "website", nil)
	check(alerts, true, "alerts", nil)
	check(phone, true, "phone", nil)
	check(laptop, true, "laptop", nil)
	check(tablet, true, "", scram.ErrInvalidProof)
	check(other, true, "", scram.ErrInvalidProof)
	// Not for submission: no send keys.
	check(website, false, "", scram.ErrInvalidProof)
	check(phone, false, "phone", nil)
	check("testtest2", false, "password", nil)

	// Use is recorded.
	sks, err := acc.SendKeys(ctx)
	tcheck(t, err, "list send keys")
	for _, sk := range sks {
		if sk.LastUsed.IsZero() {
			t.Fatalf("send key %q: no last use", sk.Name)
		}
	}
	aps, err := AppPasswords(ctx, "mjl")
	tcheck(t, err, "list app passwords")
	for _, ap := range aps {
		if used := ap.LastUsed != nil && ap.LastAddress == "192.0.2.1"; used != (ap.Name != "tablet") {
			t.Fatalf("app password %q: last use %v from %q", ap.Name, ap.LastUsed, ap.LastAddress)
		}
	}

	// From before keys were kept, or with another salt: works again once the value
	// itself was given.
	for _, old := range []SCRAM{{}, {Salt: []byte("other salt"), Iterations: 4096, StoredKey: []byte("x"), ServerKey: []byte("x")}} {
		_, err = bstore.QueryDB[SendKey](ctx, acc.DB).FilterID(websiteInfo.ID).UpdateFields(map[string]any{"SCRAMSHA1": old, "SCRAMSHA256": old})
		tcheck(t, err, "clear scram keys")
		check(website, true, "", scram.ErrInvalidProof)
		_, err = acc.SendKeyCheck(ctx, website)
		tcheck(t, err, "check send key")
		check(website, true, "website", nil)

		_, err = bstore.QueryDB[AppPassword](ctx, AuthDB).FilterID(phoneInfo.ID).UpdateFields(map[string]any{"SCRAMSHA1": old, "SCRAMSHA256": old})
		tcheck(t, err, "clear scram keys")
		check(phone, true, "", scram.ErrInvalidProof)
		a, _, _, err := OpenEmailAppPassword(ctx, log, "mjl@mox.example", phone, AppPasswordMail, "")
		tcheck(t, err, "open with app password")
		tcheck(t, a.Close(), "close account")
		check(phone, true, "phone", nil)
	}

	// Removed: refused, also between the client's first and final message.
	creds, _, _, err := acc.SCRAMCredentials(ctx, sha256.New, true)
	tcheck(t, err, "scram credentials")
	if len(creds) != 5 {
		t.Fatalf("got %d credentials, want 5", len(creds))
	}
	tcheck(t, acc.SendKeyRemove(ctx, websiteInfo.ID), "remove send key")
	tcheck(t, AppPasswordRemove(ctx, "mjl", phoneInfo.ID), "remove app password")
	check(website, true, "", scram.ErrInvalidProof)
	check(phone, true, "", scram.ErrInvalidProof)

	// A password change removes app passwords.
	tcheck(t, acc.SetPassword(log, "testtest3"), "change password")
	check(laptop, true, "", scram.ErrInvalidProof)
	check("testtest3", true, "password", nil)
	check(alerts, true, "alerts", nil)
}
