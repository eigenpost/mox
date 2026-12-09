package smtpserver

import (
	"crypto/tls"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/sasl"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/smtpclient"
	"github.com/mjl-/mox/store"
)

// identitySetup configures the identity service with one client and returns a
// session and access token for the account.
func identitySetup(t *testing.T, account, address string) (sid, access string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("epcs_test"), bcrypt.MinCost)
	tcheck(t, err, "bcrypt")
	mox.Conf.Static.Identity = &config.Identity{Clients: map[string]config.IdentityClient{
		"webmail": {Name: "Test webmail", SecretHash: string(hash)},
	}}
	t.Cleanup(func() { mox.Conf.Static.Identity = nil })
	tcheck(t, identity.Init(ctxbg), "identity init")
	s, access, _, err := identity.NewSession(ctxbg, "webmail", account, address, "", "")
	tcheck(t, err, "new identity session")
	return s.SessionID, access
}

// tokenClient is a SASL client for XOAUTH2 or OAUTHBEARER. After an error
// challenge, it sends the dummy response.
type tokenClient struct {
	mech    string
	initial []byte
	failing bool // Expect the OAUTHBEARER error challenge.
}

func (c *tokenClient) Info() (string, bool) {
	return c.mech, true
}

func (c *tokenClient) Next(fromServer []byte) ([]byte, bool, error) {
	if fromServer == nil {
		return c.initial, !c.failing, nil
	}
	return []byte{1}, true, nil
}

func xoauth2Client(address, token string) sasl.Client {
	return &tokenClient{"XOAUTH2", []byte("user=" + address + "\x01auth=Bearer " + token + "\x01\x01"), false}
}

func oauthbearerClient(address, token string, failing bool) sasl.Client {
	return &tokenClient{"OAUTHBEARER", []byte("n,a=" + address + ",\x01auth=Bearer " + token + "\x01\x01"), failing}
}

func TestAuthToken(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	ts.submission = true
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")

	var mechanisms []string
	// send signs in with client and submits a message; it returns the error.
	send := func(client sasl.Client) error {
		t.Helper()
		ts.auth = func(mechs []string, cs *tls.ConnectionState) (sasl.Client, error) {
			mechanisms = mechs
			return client, nil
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
	expect := func(err error, expErr *smtpclient.Error) {
		t.Helper()
		var cerr smtpclient.Error
		if expErr == nil && err != nil || expErr != nil && (err == nil || !errors.As(err, &cerr) || cerr.Code != expErr.Code || cerr.Secode != expErr.Secode) {
			t.Fatalf("got err:\n%#v (%q)\nexpected:\n%#v", err, err, expErr)
		}
	}

	expect(send(xoauth2Client("mjl@mox.example", access)), nil)
	if !slices.Contains(mechanisms, "XOAUTH2") || !slices.Contains(mechanisms, "OAUTHBEARER") {
		t.Fatalf("token mechanisms not offered: %v", mechanisms)
	}
	expect(send(oauthbearerClient("mjl@mox.example", access, false)), nil)
	expect(send(xoauth2Client("other@mox.example", access)), badCreds)
	expect(send(oauthbearerClient("other@mox.example", access, true)), badCreds)
	expect(send(xoauth2Client("mjl@mox.example", "bogus")), badCreds)

	// Expired.
	identity.TimeNow = func() time.Time { return time.Now().Add(time.Hour) }
	err := send(xoauth2Client("mjl@mox.example", access))
	identity.TimeNow = time.Now
	expect(err, badCreds)

	// The login attempt names the mechanism and client.
	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "oauthbearer" && la.UserAgent == "Test webmail" && la.Result == store.AuthSuccess && la.Protocol == "submission"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for token sign-in")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Without TLS: not offered, and refused.
	ts.tlsmode = smtpclient.TLSSkip
	err = send(xoauth2Client("mjl@mox.example", access))
	expect(err, &smtpclient.Error{Code: smtp.C538EncReqForAuth, Secode: smtp.SePol7EncReqForAuth11})
	if slices.Contains(mechanisms, "XOAUTH2") || slices.Contains(mechanisms, "OAUTHBEARER") {
		t.Fatalf("token mechanisms offered without tls: %v", mechanisms)
	}
	ts.tlsmode = smtpclient.TLSOpportunistic

	// System and disabled accounts are refused.
	_, sysAccess := identitySetup(t, "system", "system@mox.example")
	expect(send(xoauth2Client("system@mox.example", sysAccess)), &smtpclient.Error{Code: smtp.C525AccountDisabled, Secode: smtp.SePol7AccountDisabled13})
	_, disAccess := identitySetup(t, "disabled", "disabled@mox.example")
	expect(send(xoauth2Client("disabled@mox.example", disAccess)), &smtpclient.Error{Code: smtp.C525AccountDisabled, Secode: smtp.SePol7AccountDisabled13})

	// Revoked.
	tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
	expect(send(xoauth2Client("mjl@mox.example", access)), badCreds)

	// Not configured: refused.
	_, access = identitySetup(t, "mjl", "mjl@mox.example")
	mox.Conf.Static.Identity = nil
	expect(send(xoauth2Client("mjl@mox.example", access)), &smtpclient.Error{Code: smtp.C504ParamNotImpl, Secode: smtp.SeProto5BadParams4})
}

// A connection signed in with a token is closed when its session ends.
func TestAuthTokenSessionEnded(t *testing.T) {
	identity.SessionCheckInterval = 20 * time.Millisecond
	defer func() { identity.SessionCheckInterval = time.Minute }()

	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	ts.submission = true
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")
	ts.auth = func(mechs []string, cs *tls.ConnectionState) (sasl.Client, error) {
		return xoauth2Client("mjl@mox.example", access), nil
	}
	ts.run(func(client *smtpclient.Client) {
		tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
		time.Sleep(200 * time.Millisecond)
		err := client.Deliver(ctxbg, "mjl@mox.example", "remote@example.org", int64(len(submitMessage)), strings.NewReader(submitMessage), false, false, false)
		if err == nil {
			t.Fatalf("delivery on connection of ended session succeeded")
		}
	})
}
