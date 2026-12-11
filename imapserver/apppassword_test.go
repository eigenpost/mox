package imapserver

import (
	"encoding/base64"
	"slices"
	"testing"
	"time"

	"github.com/mjl-/mox/store"
)

func plainAuth(username, password string) string {
	return base64.StdEncoding.EncodeToString([]byte("\u0000" + username + "\u0000" + password))
}

// waitLoginAttempt waits for a login attempt of the account to be written that
// matches fn.
func waitLoginAttempt(t *testing.T, account string, fn func(la store.LoginAttempt) bool) {
	t.Helper()
	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, account, 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, fn) {
			return
		} else if i == 100 {
			t.Fatalf("no matching login attempt")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAppPassword(t *testing.T) {
	tc := startArgs(t, false, true, true, true, true, "mjl")
	// Kept open until the end: closing the first connection stops the switchboard.
	defer tc.close()

	mail, mailInfo, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	cal, _, err := store.AppPasswordCreate(ctxbg, "mjl", "tablet", store.AppPasswordCalendar)
	tcheck(t, err, "create app password")
	both, _, err := store.AppPasswordCreate(ctxbg, "mjl", "laptop", store.AppPasswordBoth)
	tcheck(t, err, "create app password")

	// Calendar only: refused.
	tc.transactf("no", "authenticate plain %s", plainAuth("mjl@mox.example", cal))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "login mjl@mox.example %s", cal)
	tc.xcodeWord("AUTHENTICATIONFAILED")
	// Prefix is exact.
	tc.transactf("no", "authenticate plain %s", plainAuth("mjl@mox.example", "EPAP_"+mail[len(store.AppPasswordPrefix):]))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	// Not the password, which isn't an app password.
	tc.transactf("no", "authenticate plain %s", plainAuth("mjl@mox.example", store.AppPasswordPrefix+password0))
	tc.xcodeWord("AUTHENTICATIONFAILED")

	tc.transactf("ok", "authenticate plain %s", plainAuth("mjl@mox.example", mail))
	waitLoginAttempt(t, "mjl", func(la store.LoginAttempt) bool {
		return la.AuthMech == "plain" && la.UserAgent == "phone" && la.Result == store.AuthSuccess && la.Protocol == "imap"
	})

	// LOGIN, with another address of the account, and scope both.
	tc2 := startArgs(t, false, false, true, true, false, "mjl")
	tc2.transactf("ok", "login sub1@mox.example %s", both)
	tc2.closeNoWait()
	waitLoginAttempt(t, "mjl", func(la store.LoginAttempt) bool {
		return la.AuthMech == "login" && la.UserAgent == "laptop" && la.Result == store.AuthSuccess
	})

	// Removed: refused.
	tcheck(t, store.AppPasswordRemove(ctxbg, "mjl", mailInfo.ID), "remove app password")
	tc2 = startArgs(t, false, false, true, true, false, "mjl")
	tc2.transactf("no", "authenticate plain %s", plainAuth("mjl@mox.example", mail))
	tc2.xcodeWord("AUTHENTICATIONFAILED")
	tc2.closeNoWait()

	// A password change removes them all.
	tc2 = startArgs(t, false, false, true, true, true, "mjl")
	tc2.transactf("no", "login mjl@mox.example %s", both)
	tc2.xcodeWord("AUTHENTICATIONFAILED")
	tc2.closeNoWait()
}

// App passwords need TLS, also on a listener that allows passwords without it.
func TestAppPasswordNoTLS(t *testing.T) {
	tc := startArgs(t, false, true, false, true, true, "mjl")
	defer tc.close()

	mail, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	tc.transactf("no", "authenticate plain %s", plainAuth("mjl@mox.example", mail))
	tc.xcodeWord("PRIVACYREQUIRED")
	tc.transactf("no", "login mjl@mox.example %s", mail)
	tc.xcodeWord("PRIVACYREQUIRED")
	tc.transactf("ok", "authenticate plain %s", plainAuth("mjl@mox.example", password0))
}

func TestAppPasswordRefusedAccounts(t *testing.T) {
	tc := startArgs(t, false, true, true, true, true, "mjl")
	defer tc.close()

	for _, account := range []string{"disabled", "system"} {
		value, _, err := store.AppPasswordCreate(ctxbg, account, "phone", store.AppPasswordBoth)
		tcheck(t, err, "create app password")
		tc2 := startArgs(t, false, false, true, true, false, "mjl")
		tc2.transactf("no", "authenticate plain %s", plainAuth(account+"@mox.example", value))
		tc2.xcode(nil)
		tc2.transactf("no", "login %s@mox.example %s", account, value)
		tc2.xcode(nil)
		tc2.closeNoWait()
	}
	waitLoginAttempt(t, "system", func(la store.LoginAttempt) bool {
		return la.Result == store.AuthSystemAccount && la.UserAgent == "phone"
	})
	waitLoginAttempt(t, "disabled", func(la store.LoginAttempt) bool {
		return la.Result == store.AuthLoginDisabled && la.UserAgent == "phone"
	})
}
