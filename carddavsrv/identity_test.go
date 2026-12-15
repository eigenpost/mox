package carddavsrv

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

func TestBearer(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/carddavsrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/carddavsrv/mox.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	defer func() {
		tcheck(t, store.Close(), "store close")
	}()
	defer store.Switchboard()()

	hash, err := bcrypt.GenerateFromPassword([]byte("epcs_test"), bcrypt.MinCost)
	tcheck(t, err, "bcrypt")
	mox.Conf.Static.Identity = &config.Identity{Clients: map[string]config.IdentityClient{
		"webmail": {Name: "Test webmail", SecretHash: string(hash)},
	}}
	defer func() { mox.Conf.Static.Identity = nil }()
	tcheck(t, identity.Init(ctxbg), "identity init")

	newToken := func(account, address string) (string, string) {
		t.Helper()
		s, access, _, err := identity.NewSession(ctxbg, "webmail", account, address, "", "")
		tcheck(t, err, "new session")
		return s.SessionID, access
	}
	sid, access := newToken("mjl", "mjl@mox.example")
	_, sysAccess := newToken("system", "system@mox.example")

	srv := httptest.NewServer(NewServer("/dav/card/", false))
	defer srv.Close()

	do := func(path, token string) *http.Response {
		t.Helper()
		req, err := http.NewRequest("PROPFIND", srv.URL+path, nil)
		tcheck(t, err, "request")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Depth", "0")
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		resp.Body.Close()
		return resp
	}
	expectInvalid := func(resp *http.Response) {
		t.Helper()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatalf("got %d %q, want 401 with bearer error", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}

	if resp := do("/dav/card/mjl/", access); resp.StatusCode != http.StatusMultiStatus {
		t.Fatalf("propfind with token: %d", resp.StatusCode)
	}
	// Only the token's own account.
	if resp := do("/dav/card/other/", access); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("propfind other account with token: %d", resp.StatusCode)
	}
	expectInvalid(do("/dav/card/", "bogus"))
	expectInvalid(do("/dav/card/", sysAccess))

	identity.TimeNow = func() time.Time { return time.Now().Add(time.Hour) }
	expectInvalid(do("/dav/card/", access))
	identity.TimeNow = time.Now

	tcheck(t, store.IdentitySessionEnd(ctxbg, mlog.New("carddavsrv", nil), "webmail", sid), "end session")
	expectInvalid(do("/dav/card/", access))

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "bearer" && la.UserAgent == "Test webmail" && la.Result == store.AuthSuccess && la.Protocol == "carddav"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for token sign-in")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Without the identity service, a bearer token is no credential at all.
	_, access = newToken("mjl", "mjl@mox.example")
	mox.Conf.Static.Identity = nil
	if resp := do("/dav/card/", access); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Basic realm="carddav"` {
		t.Fatalf("token without identity service: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}
