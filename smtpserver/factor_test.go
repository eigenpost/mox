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
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/sasl"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/smtpclient"
	"github.com/mjl-/mox/store"
)

// While the domain requires a second factor, submission refuses the main
// password on every mechanism; app passwords, send keys and tokens work.
func TestSecondFactorRequired(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	ts.submission = true

	_, access := identitySetup(t, "mjl", "mjl@mox.example")
	d := mox.Conf.Dynamic.Domains["mox.example"]
	d.SecondFactor = "required"
	mox.Conf.Dynamic.Domains["mox.example"] = d
	defer func() {
		d.SecondFactor = ""
		mox.Conf.Dynamic.Domains["mox.example"] = d
	}()

	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	key, _, err := ts.acc.SendKeyCreate(ctxbg, "printer")
	tcheck(t, err, "create send key")

	plain := func(user, pass string, cs *tls.ConnectionState) sasl.Client { return sasl.NewClientPlain(user, pass) }
	login := func(user, pass string, cs *tls.ConnectionState) sasl.Client { return sasl.NewClientLogin(user, pass) }
	scram := func(user, pass string, cs *tls.ConnectionState) sasl.Client {
		return sasl.NewClientSCRAMSHA256(user, pass, false)
	}
	token := func(user, pass string, cs *tls.ConnectionState) sasl.Client { return xoauth2Client(user, pass) }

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
	expectBadCreds := func(err error) {
		t.Helper()
		var cerr smtpclient.Error
		if err == nil || !errors.As(err, &cerr) || cerr.Code != smtp.C535AuthBadCreds {
			t.Fatalf("got %v, want 535", err)
		}
	}

	expectBadCreds(send(plain, "mjl@mox.example", password0))
	expectBadCreds(send(login, "mjl@mox.example", password0))
	expectBadCreds(send(scram, "mjl@mox.example", password0))
	if err := send(plain, "mjl@mox.example", app); err != nil {
		t.Fatalf("app password: %v", err)
	}
	if err := send(plain, "mjl@mox.example", key); err != nil {
		t.Fatalf("send key: %v", err)
	}
	if err := send(scram, "mjl@mox.example", app); err != nil {
		t.Fatalf("app password over scram: %v", err)
	}
	if err := send(scram, "mjl@mox.example", key); err != nil {
		t.Fatalf("send key over scram: %v", err)
	}
	if err := send(token, "mjl@mox.example", access); err != nil {
		t.Fatalf("token: %v", err)
	}

	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		n := 0
		for _, mech := range []string{"plain", "login", "scram-sha-256"} {
			if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
				return la.AuthMech == mech && la.Result == store.AuthFactorRequired
			}) {
				n++
			}
		}
		if n == 3 {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("no factorrequired login attempts: %v", las)
		}
	}
}
