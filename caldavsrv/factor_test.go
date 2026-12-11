package caldavsrv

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

// While the domain requires a second factor, Basic with the main password is
// refused; app passwords and tokens work, setup tokens don't.
func TestSecondFactorRequired(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/caldavsrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/caldavsrv/mox.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	defer func() {
		tcheck(t, store.Close(), "store close")
	}()
	defer store.Switchboard()()

	log := mlog.New("caldavsrv", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	tcheck(t, acc.SetPassword(log, "testtest"), "set password")
	tcheck(t, acc.Close(), "close account")

	hash, err := bcrypt.GenerateFromPassword([]byte("epcs_test"), bcrypt.MinCost)
	tcheck(t, err, "bcrypt")
	mox.Conf.Static.Identity = &config.Identity{Clients: map[string]config.IdentityClient{
		"webmail": {Name: "Test webmail", SecretHash: string(hash)},
	}}
	defer func() { mox.Conf.Static.Identity = nil }()
	tcheck(t, identity.Init(ctxbg), "identity init")
	_, access, _, err := identity.NewSession(ctxbg, "webmail", "mjl", "mjl@mox.example", "", "")
	tcheck(t, err, "new session")

	d := mox.Conf.Dynamic.Domains["mox.example"]
	d.SecondFactor = "required"
	mox.Conf.Dynamic.Domains["mox.example"] = d
	// The account has no factor: a new session gets a setup token.
	_, setupAccess, _, err := identity.NewSession(ctxbg, "webmail", "mjl", "mjl@mox.example", "", "")
	tcheck(t, err, "new session")
	cal, _, err := store.AppPasswordCreate(ctxbg, "mjl", "tablet", store.AppPasswordCalendar)
	tcheck(t, err, "create app password")

	srv := httptest.NewServer(NewServer("/dav/cal/", false))
	defer srv.Close()
	do := func(user, pass, token string) int {
		t.Helper()
		req, err := http.NewRequest("PROPFIND", srv.URL+"/dav/cal/", nil)
		tcheck(t, err, "request")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.SetBasicAuth(user, pass)
		}
		req.Header.Set("Depth", "0")
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := do("mjl@mox.example", "testtest", ""); s != http.StatusUnauthorized {
		t.Fatalf("password: %d", s)
	}
	if s := do("mjl@mox.example", cal, ""); s != http.StatusMultiStatus {
		t.Fatalf("app password: %d", s)
	}
	if s := do("", "", access); s != http.StatusMultiStatus {
		t.Fatalf("token: %d", s)
	}
	if s := do("", "", setupAccess); s != http.StatusUnauthorized {
		t.Fatalf("setup token: %d", s)
	}
	// Optional again: the password works.
	d.SecondFactor = "optional"
	mox.Conf.Dynamic.Domains["mox.example"] = d
	if s := do("mjl@mox.example", "testtest", ""); s != http.StatusMultiStatus {
		t.Fatalf("password, optional: %d", s)
	}
	d.SecondFactor = ""
	mox.Conf.Dynamic.Domains["mox.example"] = d

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "httpbasic" && la.Result == store.AuthFactorRequired && la.Protocol == "caldav"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no factorrequired login attempt: %v", las)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
