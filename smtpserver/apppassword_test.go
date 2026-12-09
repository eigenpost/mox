package smtpserver

import (
	"crypto/tls"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/sasl"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/smtpclient"
	"github.com/mjl-/mox/store"
)

func TestAppPassword(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	ts.submission = true

	create := func(account, name string, scope store.AppPasswordScope) (string, store.AppPasswordInfo) {
		t.Helper()
		value, info, err := store.AppPasswordCreate(ctxbg, account, name, scope)
		tcheck(t, err, "create app password")
		return value, info
	}
	mail, mailInfo := create("mjl", "phone", store.AppPasswordMail)
	cal, _ := create("mjl", "tablet", store.AppPasswordCalendar)
	both, _ := create("mjl", "laptop", store.AppPasswordBoth)
	system, _ := create("system", "phone", store.AppPasswordBoth)
	disabled, _ := create("disabled", "phone", store.AppPasswordBoth)

	plain := func(user, pass string, cs *tls.ConnectionState) sasl.Client { return sasl.NewClientPlain(user, pass) }
	login := func(user, pass string, cs *tls.ConnectionState) sasl.Client { return sasl.NewClientLogin(user, pass) }

	send := func(authfn func(user, pass string, cs *tls.ConnectionState) sasl.Client, user, pass string) error {
		t.Helper()
		ts.auth = func(mechanisms []string, cs *tls.ConnectionState) (sasl.Client, error) {
			return authfn(user, pass, cs), nil
		}
		var rerr error
		ts.runx(func(err error, client *smtpclient.Client) {
			if err == nil {
				err = client.Deliver(ctxbg, "mjl@mox.example", "remote@example.org", int64(len(submitMessage)), strings.NewReader(submitMessage), false, false, false)
			}
			rerr = err
		})
		return rerr
	}
	badCreds := &smtpclient.Error{Code: smtp.C535AuthBadCreds, Secode: smtp.SePol7AuthBadCreds8}
	disabledErr := &smtpclient.Error{Code: smtp.C525AccountDisabled, Secode: smtp.SePol7AccountDisabled13}
	expect := func(err error, expErr *smtpclient.Error) {
		t.Helper()
		var cerr smtpclient.Error
		if expErr == nil && err != nil || expErr != nil && (err == nil || !errors.As(err, &cerr) || cerr.Code != expErr.Code || cerr.Secode != expErr.Secode) {
			t.Fatalf("got err:\n%#v (%q)\nexpected:\n%#v", err, err, expErr)
		}
	}

	expect(send(plain, "mjl@mox.example", mail), nil)
	expect(send(login, "mjl@mox.example", both), nil)
	// Any address of the account.
	expect(send(plain, "mjl@mox2.example", mail), nil)
	// Calendar only.
	expect(send(plain, "mjl@mox.example", cal), badCreds)
	// Exact prefix; the password is no app password.
	expect(send(plain, "mjl@mox.example", "EPAP_"+mail[len(store.AppPasswordPrefix):]), badCreds)
	expect(send(plain, "mjl@mox.example", store.AppPasswordPrefix+password0), badCreds)
	// System and disabled accounts refuse, unlike for send keys.
	expect(send(plain, "system@mox.example", system), disabledErr)
	expect(send(plain, "disabled@mox.example", disabled), disabledErr)

	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 50)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Result == store.AuthSuccess && la.AuthMech == "plain" && la.UserAgent == "phone"
		}) && slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Result == store.AuthSuccess && la.AuthMech == "login" && la.UserAgent == "laptop"
		}) {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("no successful app password login attempts naming the app: %v", las)
		}
	}

	// Removed.
	tcheck(t, store.AppPasswordRemove(ctxbg, "mjl", mailInfo.ID), "remove")
	expect(send(plain, "mjl@mox.example", mail), badCreds)

	// TLS required, though passwords are allowed without on this listener.
	ts.tlsmode = smtpclient.TLSSkip
	expect(send(plain, "mjl@mox.example", both), &smtpclient.Error{Code: smtp.C538EncReqForAuth, Secode: smtp.SePol7EncReqForAuth11})
}
