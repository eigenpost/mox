package imapserver

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/scram"
	"github.com/mjl-/mox/store"
)

// requireSecondFactor sets SecondFactor required for the test domain until the
// test ends.
func requireSecondFactor(t *testing.T) {
	t.Helper()
	d := mox.Conf.Dynamic.Domains["mox.example"]
	d.SecondFactor = "required"
	mox.Conf.Dynamic.Domains["mox.example"] = d
	t.Cleanup(func() {
		d.SecondFactor = ""
		mox.Conf.Dynamic.Domains["mox.example"] = d
	})
}

// While the domain requires a second factor, the main password is refused on
// every mechanism, app passwords and tokens work, setup tokens don't.
func TestSecondFactorRequired(t *testing.T) {
	tc := startArgs(t, false, true, true, true, true, "mjl")
	defer tc.close()
	// Not a setup token: made before the domain required a factor. A new session now
	// gets a setup token, the account has no factor.
	_, access := identitySetup(t, "mjl", "mjl@mox.example")
	requireSecondFactor(t)
	_, setupAccess, _, err := identity.NewSession(ctxbg, "webmail", "mjl", "mjl@mox.example", "", "")
	tcheck(t, err, "new session")
	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")

	tc.transactf("no", "authenticate plain %s", plainAuth("mjl@mox.example", password0))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "login mjl@mox.example \"%s\"", password0)
	tc.xcodeWord("AUTHENTICATIONFAILED")
	// A wrong password is still just wrong.
	tc.transactf("no", "login mjl@mox.example %s", "badpassword")
	tc.xcodeWord("AUTHENTICATIONFAILED")

	tc2 := startArgs(t, false, false, true, true, false, "mjl")
	// SCRAM completes, then the sign-in is refused.
	sc := scram.NewClient(sha256.New, "mjl@mox.example", "", false, tc2.client.TLSConnectionState())
	clientFirst, err := sc.ClientFirst()
	tcheck(t, err, "scram client first")
	tc2.client.WriteCommandf("", "authenticate SCRAM-SHA-256 %s", base64.StdEncoding.EncodeToString([]byte(clientFirst)))
	readCont := func() []byte {
		line, err := tc2.client.ReadContinuation()
		tcheck(t, err, "read continuation")
		buf, err := base64.StdEncoding.DecodeString(line)
		tcheck(t, err, "base64")
		return buf
	}
	clientFinal, err := sc.ServerFirst(readCont(), password0)
	tcheck(t, err, "scram server first")
	tc2.writelinef("%s", base64.StdEncoding.EncodeToString([]byte(clientFinal)))
	tcheck(t, sc.ServerFinal(readCont()), "scram server final")
	tc2.writelinef("")
	resp, err := tc2.client.ReadResponse()
	tcheck(t, err, "read response")
	if resp.Status != "NO" {
		t.Fatalf("scram with the password: %v", resp)
	}
	tc2.closeNoWait()

	// The setup token is refused.
	tc2 = startArgs(t, false, false, true, true, false, "mjl")
	tc2.transactf("no", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", setupAccess))
	tc2.closeNoWait()

	tc2 = startArgs(t, false, false, true, true, false, "mjl")
	tc2.transactf("ok", "authenticate plain %s", plainAuth("mjl@mox.example", app))
	tc2.closeNoWait()
	tc2 = startArgs(t, false, false, true, true, false, "mjl")
	tc2.transactf("ok", "login mjl@mox.example %s", app)
	tc2.closeNoWait()
	tc2 = startArgs(t, false, false, true, true, false, "mjl")
	tc2.transactf("ok", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	tc2.closeNoWait()

	// Login attempts are written at the next command or when the connection closes.
	for _, mech := range []string{"plain", "login", "scram-sha-256"} {
		waitLoginAttempt(t, "mjl", func(la store.LoginAttempt) bool {
			return la.AuthMech == mech && la.Result == store.AuthFactorRequired
		})
	}
}
