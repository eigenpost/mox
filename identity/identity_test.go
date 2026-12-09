package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"
	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

var ctxbg = context.Background()
var log = mlog.New("identity", nil)

const testSecret = "epcs_secretsecretsecretsecretsecretsecretsec"
const otherSecret = "epcs_othersecretothersecretothersecretother"
const testPassword = "test1234"

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

// setup loads the test config with two clients, opens the store and makes the
// signing key. The returned function closes the store.
func setup(t *testing.T) func() {
	t.Helper()
	os.RemoveAll("../testdata/identity/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/identity/mox.conf")
	mox.MustLoadConfig(true, false)
	mox.LimitersInit()
	TimeNow = time.Now

	hash := func(s string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(s), bcrypt.MinCost)
		tcheck(t, err, "bcrypt")
		return string(h)
	}
	mox.Conf.Static.Identity = &config.Identity{
		Clients: map[string]config.IdentityClient{
			"webmail": {Name: "Test webmail", SecretHash: hash(testSecret)},
			"other":   {Name: "Other app", SecretHash: hash(otherSecret)},
		},
	}

	tcheck(t, store.Init(ctxbg), "store init")
	switchStop := store.Switchboard()
	tcheck(t, Init(ctxbg), "identity init")

	for _, name := range []string{"alice", "bob", "sys", "off"} {
		acc, err := store.OpenAccount(log, name, false)
		tcheck(t, err, "open account")
		tcheck(t, acc.SetPassword(log, testPassword), "set password")
		tcheck(t, acc.Close(), "close account")
	}

	return func() {
		TimeNow = time.Now
		switchStop()
		tcheck(t, store.Close(), "store close")
		mox.Conf.Static.Identity = nil
	}
}

func TestKeysAndJWT(t *testing.T) {
	defer setup(t)()

	// Key is made at first start, readable only by mox.
	p := mox.DataDirPath(KeyFile)
	fi, err := os.Stat(p)
	tcheck(t, err, "stat key file")
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("key file mode %o, want 0600", fi.Mode().Perm())
	}
	k0, _ := currentKey()

	// A restart keeps the key.
	keys.l = nil
	tcheck(t, Init(ctxbg), "init again")
	if k, _ := currentKey(); k.kid != k0.kid {
		t.Fatalf("key changed after restart")
	}

	token, err := newAccessToken("alice", "alice@example.org", "sid0", "webmail")
	tcheck(t, err, "sign")

	// Header and claims are exactly as specified.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	hbuf, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(hbuf) != `{"alg":"EdDSA","typ":"JWT","kid":"`+k0.kid+`"}` {
		t.Fatalf("header %s", hbuf)
	}
	c, err := verifyToken(token)
	tcheck(t, err, "verify")
	if c.Issuer != "mox:mail.example.org" || c.Subject != "alice" || c.Email != "alice@example.org" || c.SessionID != "sid0" || c.ClientID != "webmail" || c.Audience != "mail" || !slices.Equal(c.AMR, []string{"pwd"}) || c.Expires-c.IssuedAt != 900 {
		t.Fatalf("claims %#v", c)
	}

	expectInvalid := func(token, why string) {
		t.Helper()
		if _, err := verifyToken(token); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("%s: got %v, want ErrInvalidToken", why, err)
		}
	}

	// Expiry, with clock leeway.
	TimeNow = func() time.Time { return time.Now().Add(15*time.Minute + 20*time.Second) }
	_, err = verifyToken(token)
	tcheck(t, err, "verify within leeway")
	TimeNow = func() time.Time { return time.Now().Add(15*time.Minute + 40*time.Second) }
	expectInvalid(token, "expired")
	TimeNow = time.Now

	// Other audience.
	c.Audience = "other"
	other, err := signToken(c)
	tcheck(t, err, "sign")
	expectInvalid(other, "other audience")
	c.Audience = Audience

	// Other issuer.
	c.Issuer = "mox:other.example.org"
	other, err = signToken(c)
	tcheck(t, err, "sign")
	expectInvalid(other, "other issuer")
	c.Issuer = issuer()

	// Tampered payload: claims changed after signing.
	c.Subject = "bob"
	cbuf, _ := json.Marshal(c)
	expectInvalid(parts[0]+"."+base64.RawURLEncoding.EncodeToString(cbuf)+"."+parts[2], "tampered")
	c.Subject = "alice"

	// Signed with a key we don't have, but claiming our kid.
	_, otherKey, _ := ed25519.GenerateKey(nil)
	sig := ed25519.Sign(otherKey, []byte(parts[0]+"."+parts[1]))
	expectInvalid(parts[0]+"."+parts[1]+"."+base64.RawURLEncoding.EncodeToString(sig), "wrong key")

	// Unknown kid.
	hbuf, _ = json.Marshal(jwtHeader{"EdDSA", "JWT", "unknown"})
	h := base64.RawURLEncoding.EncodeToString(hbuf)
	sig = ed25519.Sign(k0.private, []byte(h+"."+parts[1]))
	expectInvalid(h+"."+parts[1]+"."+base64.RawURLEncoding.EncodeToString(sig), "unknown kid")

	// Other algorithm.
	hbuf, _ = json.Marshal(jwtHeader{"none", "JWT", k0.kid})
	expectInvalid(base64.RawURLEncoding.EncodeToString(hbuf)+"."+parts[1]+".", "alg none")

	expectInvalid("garbage", "garbage")
	expectInvalid(token+"x", "bad signature encoding")

	// After rotation, new tokens use the new key, and the old key still verifies for
	// an hour.
	tcheck(t, RotateKey(ctxbg), "rotate")
	k1, _ := currentKey()
	if k1.kid == k0.kid {
		t.Fatalf("same key after rotation")
	}
	_, err = verifyToken(token)
	tcheck(t, err, "verify old token after rotation")
	newToken, err := newAccessToken("alice", "alice@example.org", "sid0", "webmail")
	tcheck(t, err, "sign with new key")
	if !strings.Contains(newToken, ".") || strings.HasPrefix(newToken, parts[0]) {
		t.Fatalf("new token signed with old key")
	}
	if l := validKeys(); len(l) != 2 {
		t.Fatalf("got %d valid keys, want 2", len(l))
	}
	TimeNow = func() time.Time { return time.Now().Add(RetiredKeyValid + time.Second) }
	if l := validKeys(); len(l) != 1 || l[0].kid != k1.kid {
		t.Fatalf("old key still valid after an hour")
	}
	TimeNow = time.Now

	// Rotation survives a restart.
	keys.l = nil
	tcheck(t, Init(ctxbg), "init after rotation")
	if k, _ := currentKey(); k.kid != k1.kid {
		t.Fatalf("current key not kept")
	}
	_, err = verifyToken(token)
	tcheck(t, err, "verify old token after restart")
}

func TestSessions(t *testing.T) {
	defer setup(t)()

	s, access, refresh, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "192.0.2.1", "Firefox")
	tcheck(t, err, "new session")
	if !strings.HasPrefix(refresh, store.IdentityRefreshPrefix) || len(refresh) != 5+43 {
		t.Fatalf("refresh token %q", refresh)
	}
	if len(s.SessionID) != 22 {
		t.Fatalf("session id %q", s.SessionID)
	}
	if _, err := verifyToken(access); err != nil {
		t.Fatalf("access token: %v", err)
	}

	// Only a hash of the refresh token is stored.
	stored, err := store.IdentitySessionGet(ctxbg, s.SessionID)
	tcheck(t, err, "get session")
	if strings.Contains(stored.RefreshHash, refresh) || stored.RefreshHash == "" {
		t.Fatalf("refresh token stored in plain")
	}

	noCheck := func(store.IdentitySession) error { return nil }

	// Rotation: the new token works, the old one used again ends the session.
	s1, refresh1, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", refresh, "192.0.2.2", noCheck)
	tcheck(t, err, "refresh")
	if refresh1 == refresh || s1.LastRemoteIP != "192.0.2.2" {
		t.Fatalf("refresh did not rotate")
	}
	// Another client can't use the token.
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "other", refresh1, "", noCheck); !errors.Is(err, store.ErrIdentitySessionUnknown) {
		t.Fatalf("refresh by other client: %v", err)
	}
	// A failing check leaves the token as it was.
	errCheck := errors.New("check")
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", refresh1, "", func(store.IdentitySession) error { return errCheck }); !errors.Is(err, errCheck) {
		t.Fatalf("refresh with failing check: %v", err)
	}
	_, refresh2, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", refresh1, "", noCheck)
	tcheck(t, err, "refresh again")
	if store.IdentitySessionEnded(s.SessionID) {
		t.Fatalf("session ended too early")
	}
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", refresh1, "", noCheck); !errors.Is(err, store.ErrIdentityRefreshReused) {
		t.Fatalf("reuse: got %v, want ErrIdentityRefreshReused", err)
	}
	if !store.IdentitySessionEnded(s.SessionID) {
		t.Fatalf("session not ended after reuse")
	}
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", refresh2, "", noCheck); !errors.Is(err, store.ErrIdentitySessionUnknown) {
		t.Fatalf("refresh of ended session: %v", err)
	}
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", "eprt_unknown", "", noCheck); !errors.Is(err, store.ErrIdentitySessionUnknown) {
		t.Fatalf("refresh with unknown token: %v", err)
	}
	// A value with another prefix is never tried as refresh token.
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", testSecret, "", noCheck); !errors.Is(err, store.ErrIdentitySessionUnknown) {
		t.Fatalf("refresh with client secret: %v", err)
	}
	// The ended session's access token is refused.
	if _, _, err := OpenAccount(ctxbg, log, "alice@example.org", access); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token of ended session: %v", err)
	}

	// Expiry after 30 days unused.
	s, _, refresh, err = NewSession(ctxbg, "webmail", "alice", "alice@example.org", "192.0.2.1", "")
	tcheck(t, err, "new session")
	err = store.AuthDB.Write(ctxbg, func(tx *bstore.Tx) error {
		xs, err := bstore.QueryTx[store.IdentitySession](tx).FilterNonzero(store.IdentitySession{SessionID: s.SessionID}).Get()
		if err != nil {
			return err
		}
		xs.LastUsed = time.Now().Add(-store.IdentitySessionMaxUnused - time.Minute)
		return tx.Update(&xs)
	})
	tcheck(t, err, "age session")
	if _, _, err := store.IdentitySessionRefresh(ctxbg, log, "webmail", refresh, "", noCheck); !errors.Is(err, store.ErrIdentitySessionUnknown) {
		t.Fatalf("refresh of expired session: %v", err)
	}
	if !store.IdentitySessionEnded(s.SessionID) {
		t.Fatalf("expired session not ended")
	}

	// A password change ends all sessions of the account, not those of others.
	sa1, _, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")
	sa2, _, _, err := NewSession(ctxbg, "other", "alice", "alice2@example.org", "", "")
	tcheck(t, err, "new session")
	sb, _, _, err := NewSession(ctxbg, "webmail", "bob", "bob@example.org", "", "")
	tcheck(t, err, "new session")
	acc, err := store.OpenAccount(log, "alice", false)
	tcheck(t, err, "open account")
	tcheck(t, acc.SetPassword(log, "newpassword"), "set password")
	tcheck(t, acc.Close(), "close account")
	if !store.IdentitySessionEnded(sa1.SessionID) || !store.IdentitySessionEnded(sa2.SessionID) {
		t.Fatalf("sessions not ended after password change")
	}
	if store.IdentitySessionEnded(sb.SessionID) {
		t.Fatalf("session of other account ended")
	}

	// Ended sessions are known again after a restart.
	tcheck(t, store.Close(), "close store")
	tcheck(t, store.Init(ctxbg), "init store")
	if !store.IdentitySessionEnded(sa1.SessionID) || store.IdentitySessionEnded(sb.SessionID) {
		t.Fatalf("ended sessions not loaded at start")
	}

	// Sessions of a client that is no longer configured end at start.
	delete(mox.Conf.Static.Identity.Clients, "webmail")
	tcheck(t, Init(ctxbg), "init")
	if !store.IdentitySessionEnded(sb.SessionID) {
		t.Fatalf("session of removed client not ended")
	}

	// Removing a client ends its sessions.
	so, _, _, err := NewSession(ctxbg, "other", "bob", "bob@example.org", "", "")
	tcheck(t, err, "new session")
	n, err := store.IdentitySessionsEndClient(ctxbg, log, "other")
	tcheck(t, err, "end client sessions")
	if n != 1 || !store.IdentitySessionEnded(so.SessionID) {
		t.Fatalf("client sessions not ended, n %d", n)
	}
}

func TestOpenAccount(t *testing.T) {
	defer setup(t)()

	s, access, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")

	acc, tok, err := OpenAccount(ctxbg, log, "alice@example.org", access)
	tcheck(t, err, "open account")
	if acc.Name != "alice" || tok.ClientName != "Test webmail" || tok.SessionID != s.SessionID {
		t.Fatalf("got account %s, token %#v", acc.Name, tok)
	}
	tcheck(t, acc.Close(), "close account")

	// Another address of the same account.
	acc, _, err = OpenAccount(ctxbg, log, "alice2@example.org", access)
	tcheck(t, err, "open account with other address")
	tcheck(t, acc.Close(), "close account")

	// No address: the token's.
	acc, _, err = OpenAccount(ctxbg, log, "", access)
	tcheck(t, err, "open account without address")
	tcheck(t, acc.Close(), "close account")

	for _, addr := range []string{"bob@example.org", "unknown@example.org", "alice@example.com"} {
		if _, _, err := OpenAccount(ctxbg, log, addr, access); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("address %s: got %v, want ErrInvalidToken", addr, err)
		}
	}

	// A token whose client is gone.
	saved := mox.Conf.Static.Identity.Clients["webmail"]
	delete(mox.Conf.Static.Identity.Clients, "webmail")
	if _, _, err := OpenAccount(ctxbg, log, "alice@example.org", access); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token of removed client: %v", err)
	}
	mox.Conf.Static.Identity.Clients["webmail"] = saved

	// Without the identity service configured, no token works.
	conf := mox.Conf.Static.Identity
	mox.Conf.Static.Identity = nil
	if _, _, err := OpenAccount(ctxbg, log, "alice@example.org", access); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token without identity service: %v", err)
	}
	mox.Conf.Static.Identity = conf

	// The session watcher notices an ended session.
	SessionCheckInterval = 10 * time.Millisecond
	defer func() { SessionCheckInterval = time.Minute }()
	ended := make(chan struct{})
	stop := WatchSession(log, s.SessionID, func() { close(ended) })
	defer stop()
	tcheck(t, store.IdentitySessionEnd(ctxbg, log, "webmail", s.SessionID), "end session")
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatalf("watcher did not notice ended session")
	}
	if _, _, err := OpenAccount(ctxbg, log, "alice@example.org", access); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token of ended session: %v", err)
	}
}

func TestSASL(t *testing.T) {
	// Vectors for address alice@example.org and token T.
	const xoauth2 = "dXNlcj1hbGljZUBleGFtcGxlLm9yZwFhdXRoPUJlYXJlciBUAQE="
	const oauthbearer = "bixhPWFsaWNlQGV4YW1wbGUub3JnLAFhdXRoPUJlYXJlciBUAQE="
	if s := base64.StdEncoding.EncodeToString([]byte("user=alice@example.org\x01auth=Bearer T\x01\x01")); s != xoauth2 {
		t.Fatalf("xoauth2 vector: %s", s)
	}
	if s := base64.StdEncoding.EncodeToString([]byte("n,a=alice@example.org,\x01auth=Bearer T\x01\x01")); s != oauthbearer {
		t.Fatalf("oauthbearer vector: %s", s)
	}

	buf, _ := base64.StdEncoding.DecodeString(xoauth2)
	addr, token, err := ParseXOAUTH2(buf)
	tcheck(t, err, "parse xoauth2")
	if addr != "alice@example.org" || token != "T" {
		t.Fatalf("xoauth2: %q %q", addr, token)
	}
	buf, _ = base64.StdEncoding.DecodeString(oauthbearer)
	addr, token, err = ParseOAuthBearer(buf)
	tcheck(t, err, "parse oauthbearer")
	if addr != "alice@example.org" || token != "T" {
		t.Fatalf("oauthbearer: %q %q", addr, token)
	}

	// With host and port, escaped authzid, and without authzid.
	addr, token, err = ParseOAuthBearer([]byte("n,a=a=3Db=2Cc@example.org,\x01host=mail.example.org\x01port=993\x01auth=bearer T2\x01\x01"))
	tcheck(t, err, "parse oauthbearer")
	if addr != "a=b,c@example.org" || token != "T2" {
		t.Fatalf("oauthbearer: %q %q", addr, token)
	}
	addr, token, err = ParseOAuthBearer([]byte("n,,\x01auth=Bearer T3\x01\x01"))
	tcheck(t, err, "parse oauthbearer")
	if addr != "" || token != "T3" {
		t.Fatalf("oauthbearer: %q %q", addr, token)
	}

	for _, s := range []string{
		"",
		"user=alice@example.org\x01auth=Bearer T\x01",
		"user=alice@example.org\x01auth=Basic T\x01\x01",
		"auth=Bearer T\x01\x01",
		"user=alice@example.org\x01\x01",
	} {
		if _, _, err := ParseXOAUTH2([]byte(s)); err == nil {
			t.Fatalf("xoauth2 %q: no error", s)
		}
	}
	for _, s := range []string{
		"",
		"p=tls-unique,a=alice@example.org,\x01auth=Bearer T\x01\x01",
		"n,a=alice@example.org\x01auth=Bearer T\x01\x01",
		"n,a=alice@example.org,\x01auth=Bearer T\x01",
		"n,a=alice=2@example.org,\x01auth=Bearer T\x01\x01",
		"n,u=alice@example.org,\x01auth=Bearer T\x01\x01",
		"n,a=alice@example.org,\x01\x01",
	} {
		if _, _, err := ParseOAuthBearer([]byte(s)); err == nil {
			t.Fatalf("oauthbearer %q: no error", s)
		}
	}
}

func TestHTTP(t *testing.T) {
	defer setup(t)()

	srv := httptest.NewServer(Handler(false))
	defer srv.Close()

	type response struct {
		status int
		header http.Header
		body   map[string]any
	}
	do := func(method, path, id, secret string, form url.Values) response {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(form.Encode()))
		tcheck(t, err, "request")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			req.SetBasicAuth(id, secret)
		}
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		defer resp.Body.Close()
		r := response{resp.StatusCode, resp.Header, nil}
		if resp.StatusCode != http.StatusNoContent && resp.Header.Get("Content-Type") == "application/json" {
			tcheck(t, json.NewDecoder(resp.Body).Decode(&r.body), "decode response")
		}
		if cc := resp.Header.Get("Cache-Control"); path != "/identity/keys" && cc != "no-store" {
			t.Fatalf("cache-control %q", cc)
		}
		return r
	}
	expectError := func(r response, status int, code, reason string) {
		t.Helper()
		if r.status != status || r.body["error"] != code || reason != "" && r.body["reason"] != reason {
			t.Fatalf("got %d %v, want %d %s %s", r.status, r.body, status, code, reason)
		}
	}
	password := func(username, pw string, extra ...string) url.Values {
		v := url.Values{"grant_type": {"password"}, "username": {username}, "password": {pw}}
		for i := 0; i+1 < len(extra); i += 2 {
			v.Set(extra[i], extra[i+1])
		}
		return v
	}

	// Client authentication.
	for _, x := range [][2]string{{"", ""}, {"webmail", "epcs_wrong"}, {"webmail", "wrong"}, {"unknown", testSecret}, {"webmail", otherSecret}} {
		r := do("POST", "/identity/token", x[0], x[1], password("alice@example.org", testPassword))
		expectError(r, http.StatusUnauthorized, "invalid_client", "")
		if r.header.Get("WWW-Authenticate") != `Basic realm="identity"` {
			t.Fatalf("www-authenticate %q", r.header.Get("WWW-Authenticate"))
		}
	}
	mox.LimitersInit() // Client failures count for the peer, start over.

	// Requests.
	expectError(do("POST", "/identity/token", "webmail", testSecret, url.Values{}), http.StatusBadRequest, "invalid_request", "")
	expectError(do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"client_credentials"}}), http.StatusBadRequest, "unsupported_grant_type", "")
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", "")), http.StatusBadRequest, "invalid_request", "")
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "user_agent", strings.Repeat("x", 201))), http.StatusBadRequest, "invalid_request", "")
	expectError(do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"refresh_token"}}), http.StatusBadRequest, "invalid_request", "")
	if r := do("GET", "/identity/token", "", "", nil); r.status != http.StatusMethodNotAllowed {
		t.Fatalf("get token: %d", r.status)
	}

	// Refused sign-ins.
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", "wrongpass")), http.StatusBadRequest, "invalid_grant", "credentials")
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("nobody@example.org", testPassword)), http.StatusBadRequest, "invalid_grant", "credentials")
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("sys@example.org", testPassword)), http.StatusBadRequest, "invalid_grant", "system")
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("off@example.org", testPassword)), http.StatusBadRequest, "invalid_grant", "disabled")
	// A send key is never tried as password.
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", "epsk_"+strings.Repeat("x", 43))), http.StatusBadRequest, "invalid_grant", "credentials")
	mox.LimitersInit()

	// Successful sign-in.
	r := do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "user_agent", "Firefox"))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %v", r.status, r.body)
	}
	if r.body["token_type"] != "Bearer" || r.body["expires_in"] != float64(900) || r.body["account"] != "alice" || r.body["email"] != "alice@example.org" {
		t.Fatalf("token response %v", r.body)
	}
	access := r.body["access_token"].(string)
	refresh := r.body["refresh_token"].(string)
	sid := r.body["session_id"].(string)
	acc, tok, err := OpenAccount(ctxbg, log, "alice@example.org", access)
	tcheck(t, err, "access token")
	tcheck(t, acc.Close(), "close account")
	if tok.SessionID != sid {
		t.Fatalf("token for other session")
	}
	s, err := store.IdentitySessionGet(ctxbg, sid)
	tcheck(t, err, "get session")
	if s.UserAgent != "Firefox" || s.ClientID != "webmail" || s.LastRemoteIP != "127.0.0.1" {
		t.Fatalf("session %#v", s)
	}

	// Refresh.
	r = do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	if r.status != http.StatusOK || r.body["session_id"] != sid || r.body["refresh_token"] == refresh || r.body["email"] != "alice@example.org" {
		t.Fatalf("refresh: %d %v", r.status, r.body)
	}
	refresh2 := r.body["refresh_token"].(string)
	// Another client can't use it.
	expectError(do("POST", "/identity/token", "other", otherSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh2}}), http.StatusBadRequest, "invalid_grant", "credentials")
	// Old token again ends the session.
	expectError(do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}), http.StatusBadRequest, "invalid_grant", "reused")
	expectError(do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh2}}), http.StatusBadRequest, "invalid_grant", "credentials")

	// Refresh for an account that was disabled since.
	r = do("POST", "/identity/token", "webmail", testSecret, password("bob@example.org", testPassword))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %v", r.status, r.body)
	}
	bobRefresh := r.body["refresh_token"].(string)
	bobConf, _ := mox.Conf.Account("bob")
	bobConf.LoginDisabled = "moving"
	mox.Conf.Dynamic.Accounts["bob"] = bobConf
	expectError(do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {bobRefresh}}), http.StatusBadRequest, "invalid_grant", "disabled")
	bobConf.LoginDisabled = ""
	mox.Conf.Dynamic.Accounts["bob"] = bobConf
	r = do("POST", "/identity/token", "webmail", testSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {bobRefresh}})
	if r.status != http.StatusOK {
		t.Fatalf("refresh after enabling: %d %v", r.status, r.body)
	}
	bobSID := r.body["session_id"].(string)

	// Revoke: only own sessions, idempotent.
	if r := do("POST", "/identity/revoke", "other", otherSecret, url.Values{"session_id": {bobSID}}); r.status != http.StatusNoContent {
		t.Fatalf("revoke by other client: %d", r.status)
	}
	if store.IdentitySessionEnded(bobSID) {
		t.Fatalf("other client ended session")
	}
	for range 2 {
		if r := do("POST", "/identity/revoke", "webmail", testSecret, url.Values{"session_id": {bobSID}}); r.status != http.StatusNoContent {
			t.Fatalf("revoke: %d", r.status)
		}
	}
	if !store.IdentitySessionEnded(bobSID) {
		t.Fatalf("revoke did not end session")
	}
	if r := do("POST", "/identity/revoke", "webmail", testSecret, url.Values{"session_id": {"unknown"}}); r.status != http.StatusNoContent {
		t.Fatalf("revoke unknown: %d", r.status)
	}
	expectError(do("POST", "/identity/revoke", "webmail", testSecret, url.Values{}), http.StatusBadRequest, "invalid_request", "")
	expectError(do("POST", "/identity/revoke", "webmail", "epcs_wrong", url.Values{"session_id": {"x"}}), http.StatusUnauthorized, "invalid_client", "")
	mox.LimitersInit()

	// Keys.
	r = do("GET", "/identity/keys", "", "", nil)
	if r.status != http.StatusOK || r.header.Get("Cache-Control") != "max-age=300" {
		t.Fatalf("keys: %d %v", r.status, r.header)
	}
	l := r.body["keys"].([]any)
	k, _ := currentKey()
	if len(l) != 1 {
		t.Fatalf("keys %v", l)
	}
	jk := l[0].(map[string]any)
	if jk["kty"] != "OKP" || jk["crv"] != "Ed25519" || jk["kid"] != k.kid || jk["use"] != "sig" || jk["alg"] != "EdDSA" || jk["x"] != base64.RawURLEncoding.EncodeToString(k.public) {
		t.Fatalf("key %v", jk)
	}
	tcheck(t, RotateKey(ctxbg), "rotate")
	r = do("GET", "/identity/keys", "", "", nil)
	if l := r.body["keys"].([]any); len(l) != 2 {
		t.Fatalf("keys after rotation %v", l)
	}

	// The visitor's address from a trusted proxy counts for limits and login
	// history; from others, client_ip is ignored.
	expectLoginAttempt := func(remoteIP string, result store.AuthResult) {
		t.Helper()
		for range 100 {
			las, err := store.LoginAttemptList(ctxbg, "", 0)
			tcheck(t, err, "list login attempts")
			if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
				return la.RemoteIP == remoteIP && la.Protocol == "identity" && la.AuthMech == "password" && la.Result == result
			}) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no login attempt from %s with result %s", remoteIP, result)
	}
	r = do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "client_ip", "198.51.100.1"))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %v", r.status, r.body)
	}
	expectLoginAttempt("127.0.0.1", store.AuthSuccess)

	saved := mox.Conf.Static.TrustedProxyPrefixes
	defer func() { mox.Conf.Static.TrustedProxyPrefixes = saved }()
	mox.Conf.Static.TrustedProxyPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "client_ip", "bogus")), http.StatusBadRequest, "invalid_request", "")
	r = do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "client_ip", "198.51.100.2"))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %v", r.status, r.body)
	}
	s, err = store.IdentitySessionGet(ctxbg, r.body["session_id"].(string))
	tcheck(t, err, "get session")
	if s.LastRemoteIP != "198.51.100.2" {
		t.Fatalf("session remote ip %s", s.LastRemoteIP)
	}
	expectLoginAttempt("198.51.100.2", store.AuthSuccess)

	// Too many failures from one visitor: 429 for that visitor only.
	var tooMany bool
	for range 20 {
		r = do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", "wrongpass", "client_ip", "198.51.100.3"))
		if r.status == http.StatusTooManyRequests {
			tooMany = true
			break
		}
		expectError(r, http.StatusBadRequest, "invalid_grant", "credentials")
	}
	if !tooMany || r.body["error"] != "too_many_attempts" || r.header.Get("Retry-After") == "" {
		t.Fatalf("no 429 after many failures: %d %v", r.status, r.body)
	}
	expectLoginAttempt("198.51.100.3", store.AuthBadCredentials)
	// Even with the right password.
	expectError(do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "client_ip", "198.51.100.3")), http.StatusTooManyRequests, "too_many_attempts", "")
	r = do("POST", "/identity/token", "webmail", testSecret, password("alice@example.org", testPassword, "client_ip", "198.51.100.4"))
	if r.status != http.StatusOK {
		t.Fatalf("other visitor: %d %v", r.status, r.body)
	}

	// Without the identity service configured, nothing is served.
	conf := mox.Conf.Static.Identity
	mox.Conf.Static.Identity = nil
	if r := do("GET", "/identity/keys", "", "", nil); r.status != http.StatusNotFound {
		t.Fatalf("keys without identity: %d", r.status)
	}
	mox.Conf.Static.Identity = conf
}
