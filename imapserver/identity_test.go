package imapserver

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/imapclient"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

// identitySetup configures the identity service with one client, after the
// test connection has loaded the config, and returns a session and access token
// for the account.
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

func TestAuthenticateToken(t *testing.T) {
	tc := startArgs(t, false, true, true, true, true, "mjl")
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")

	// Offered after TLS.
	tc.transactf("ok", "capability")
	if s := fmt.Sprint(tc.lastResponse.Untagged); !strings.Contains(s, "AUTH=OAUTHBEARER") || !strings.Contains(s, "AUTH=XOAUTH2") {
		t.Fatalf("token mechanisms not offered: %s", s)
	}

	// Address of another account.
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("other@mox.example", access))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	// Not a token.
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", "bogus"))
	tc.xcodeWord("AUTHENTICATIONFAILED")

	// OAUTHBEARER sends the error as challenge first.
	tc.cmdf("", "authenticate oauthbearer %s", oauthbearer("other@mox.example", access))
	line, err := tc.client.Readline()
	tcheck(t, err, "read challenge")
	buf, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(line, "+ ")))
	tcheck(t, err, "decode challenge")
	if string(buf) != identity.OAuthBearerError {
		t.Fatalf("challenge %q", buf)
	}
	tc.writelinef("AQ==")
	tc.readstatus("no")
	tc.xcodeWord("AUTHENTICATIONFAILED")

	tc.transactf("ok", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	// Kept open until the end: closing the first connection stops the switchboard.
	defer tc.close()

	// The login attempt names the mechanism and client.
	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "xoauth2" && la.UserAgent == "Test webmail" && la.Result == store.AuthSuccess && la.Protocol == "imap"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for token sign-in")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Another address of the account, with OAUTHBEARER, and with the token sent
	// after a continuation.
	tc = startArgs(t, false, false, true, true, false, "mjl")
	tc.cmdf("", "authenticate oauthbearer")
	tc.readprefixline("+ ")
	tc.writelinef("%s", oauthbearer("sub1@mox.example", access))
	tc.readstatus("ok")
	tc.closeNoWait()

	// Expired token.
	tc = startArgs(t, false, false, true, true, false, "mjl")
	identity.TimeNow = func() time.Time { return time.Now().Add(time.Hour) }
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	identity.TimeNow = time.Now
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.closeNoWait()

	// Revoked session.
	tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
	tc = startArgs(t, false, false, true, true, false, "mjl")
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.closeNoWait()

	// Disabled account: the token is good, the account refuses.
	_, access = identitySetup(t, "disabled", "disabled@mox.example")
	tc = startArgs(t, false, false, true, true, false, "mjl")
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("disabled@mox.example", access))
	tc.xcode(nil)
	tc.closeNoWait()
}

func TestAuthenticateTokenNoTLS(t *testing.T) {
	tc := startArgs(t, false, true, false, true, true, "mjl")
	defer tc.close()
	_, access := identitySetup(t, "mjl", "mjl@mox.example")

	tc.transactf("ok", "capability")
	if s := fmt.Sprint(tc.lastResponse.Untagged); strings.Contains(s, "OAUTH") {
		t.Fatalf("token mechanisms offered without tls: %s", s)
	}
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	tc.transactf("no", "authenticate oauthbearer %s", oauthbearer("mjl@mox.example", access))
}

func TestAuthenticateTokenNotConfigured(t *testing.T) {
	tc := startArgs(t, false, true, true, true, true, "mjl")
	defer tc.close()
	_, access := identitySetup(t, "mjl", "mjl@mox.example")
	mox.Conf.Static.Identity = nil

	tc.transactf("ok", "capability")
	if s := fmt.Sprint(tc.lastResponse.Untagged); strings.Contains(s, "OAUTH") {
		t.Fatalf("token mechanisms offered without identity service: %s", s)
	}
	tc.transactf("no", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
}

// A connection signed in with a token is closed when its session ends.
func TestTokenSessionEnded(t *testing.T) {
	identity.SessionCheckInterval = 20 * time.Millisecond
	defer func() { identity.SessionCheckInterval = time.Minute }()

	tc := startArgs(t, false, true, true, true, true, "mjl")
	defer tc.close()
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")
	tc.transactf("ok", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	tc.transactf("ok", "noop")

	// Idle, to also see the session end while the server is waiting for the client.
	tc.cmdf("", "idle")
	tc.readprefixline("+ ")
	tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
	tc.readuntagged(imapclient.UntaggedBye{Text: "session ended"})
	tc.waitDone()
	// The server closed the connection: cleanup mustn't write to it again.
	tc.client = nil
	tc.conn.Close()
}

// Without IDLE, the next read sees the session ended.
func TestTokenSessionEndedNoIdle(t *testing.T) {
	identity.SessionCheckInterval = 20 * time.Millisecond
	defer func() { identity.SessionCheckInterval = time.Minute }()

	tc := startArgs(t, false, true, true, true, true, "mjl")
	defer tc.close()
	sid, access := identitySetup(t, "mjl", "mjl@mox.example")
	tc.transactf("ok", "authenticate xoauth2 %s", xoauth2("mjl@mox.example", access))
	tcheck(t, store.IdentitySessionEnd(ctxbg, pkglog, "webmail", sid), "end session")
	tc.readuntagged(imapclient.UntaggedBye{Text: "session ended"})
	tc.waitDone()
	// The server closed the connection: cleanup mustn't write to it again.
	tc.client = nil
	tc.conn.Close()
}
