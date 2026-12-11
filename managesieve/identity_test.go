package managesieve

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/mox-"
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

func xoauth2(address, token string) string {
	return base64.StdEncoding.EncodeToString([]byte("user=" + address + "\x01auth=Bearer " + token + "\x01\x01"))
}

func oauthbearer(address, token string) string {
	return base64.StdEncoding.EncodeToString([]byte("n,a=" + address + ",\x01auth=Bearer " + token + "\x01\x01"))
}

// startTLS starts a connection, reads the greeting and enables TLS, returning
// the capabilities sent after TLS.
func startTLS(t *testing.T) (*testconn, []string) {
	t.Helper()
	tc := start(t, &tls.Config{Certificates: []tls.Certificate{fakeCert(t)}}, false)
	tc.response()
	tc.cmd(`STARTTLS`, `OK "begin tls negotiation"`)
	tlsConn := tls.Client(tc.conn, &tls.Config{InsecureSkipVerify: true})
	tcheck(t, tlsConn.Handshake(), "tls handshake")
	tc.conn = tlsConn
	tc.br = bufio.NewReader(tlsConn)
	return tc, tc.response()
}

func TestAuthenticateToken(t *testing.T) {
	setup(t)
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")

	// Not offered or accepted before TLS.
	tc := startFrom(t, &tls.Config{Certificates: []tls.Certificate{fakeCert(t)}}, true, elsewhere)
	if l := tc.response(); slices.ContainsFunc(l, func(s string) bool { return strings.Contains(s, "OAUTH") }) {
		t.Fatalf("token mechanisms offered without tls: %v", l)
	}
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `NO "mechanism not supported"`)
	tc.close()

	// Nor from this machine, on a listener that requires TLS.
	tc = start(t, &tls.Config{Certificates: []tls.Certificate{fakeCert(t)}}, false)
	tc.response()
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `NO (ENCRYPT-NEEDED) "tls required for authentication"`)
	tc.close()

	// From this machine, accepted on a listener that allows passwords without TLS.
	tc = start(t, nil, true)
	if l := tc.response(); !slices.ContainsFunc(l, func(s string) bool { return strings.Contains(s, "OAUTHBEARER XOAUTH2") }) {
		t.Fatalf("token mechanisms not offered: %v", l)
	}
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `OK "authenticated"`)
	tc.close()

	tc, caps := startTLS(t)
	if !slices.Contains(caps, `"SASL" "SCRAM-SHA-256-PLUS SCRAM-SHA-1-PLUS SCRAM-SHA-256 SCRAM-SHA-1 PLAIN OAUTHBEARER XOAUTH2"`) {
		t.Fatalf("token mechanisms not offered: %v", caps)
	}
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("other@mox.example", access)+`"`, `NO "bad credentials"`)
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", "bogus")+`"`, `NO "bad credentials"`)
	// OAUTHBEARER sends the error as challenge first.
	tc.write(`AUTHENTICATE "OAUTHBEARER" "` + oauthbearer("system@mox.example", access) + `"` + "\r\n")
	if line := tc.readLine(); line != `"`+base64.StdEncoding.EncodeToString([]byte(identity.OAuthBearerError))+`"` {
		t.Fatalf("got %q, expected error challenge", line)
	}
	tc.cmd(`"AQ=="`, `NO "bad credentials"`)
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `OK "authenticated"`)
	tc.cmd(`LOGOUT`, `OK "bye"`)
	tc.close()

	// OAUTHBEARER, with the response after an empty challenge.
	tc, _ = startTLS(t)
	tc.write(`AUTHENTICATE "OAUTHBEARER"` + "\r\n")
	if line := tc.readLine(); line != `""` {
		t.Fatalf("got %q, expected empty challenge", line)
	}
	tc.cmd(`"`+oauthbearer("mjl@mox.example", access)+`"`, `OK "authenticated"`)
	tc.close()

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "oauthbearer" && la.UserAgent == "Test webmail" && la.Result == store.AuthSuccess && la.Protocol == "managesieve"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for token sign-in")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Expired.
	tc, _ = startTLS(t)
	identity.TimeNow = func() time.Time { return time.Now().Add(time.Hour) }
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `NO "bad credentials"`)
	identity.TimeNow = time.Now
	tc.close()

	// Revoked.
	tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
	tc, _ = startTLS(t)
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `NO "bad credentials"`)
	tc.close()

	// System account: the token is good, the account refuses.
	_, sysAccess := identitySetup(t, "system", "system@mox.example")
	tc, _ = startTLS(t)
	tc.cmdStatus(`AUTHENTICATE "XOAUTH2" "`+xoauth2("system@mox.example", sysAccess)+`"`, "NO")
	tc.close()
}

// A connection signed in with a token is closed when its session ends.
func TestTokenSessionEnded(t *testing.T) {
	identity.SessionCheckInterval = 20 * time.Millisecond
	defer func() { identity.SessionCheckInterval = time.Minute }()

	setup(t)
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")
	tc, _ := startTLS(t)
	defer tc.close()
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `OK "authenticated"`)
	tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
	select {
	case <-tc.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("connection not closed after session ended")
	}
}
