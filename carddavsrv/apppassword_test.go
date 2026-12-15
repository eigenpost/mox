package carddavsrv

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

func TestAppPassword(t *testing.T) {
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

	acc, err := store.OpenAccount(mlog.New("carddavsrv", nil), "mjl", false)
	tcheck(t, err, "open account")
	tcheck(t, acc.SetPassword(mlog.New("carddavsrv", nil), "testtest"), "set password")
	defer func() {
		tcheck(t, acc.Close(), "close account")
	}()

	create := func(account, name string, scope store.AppPasswordScope) (string, store.AppPasswordInfo) {
		t.Helper()
		value, info, err := store.AppPasswordCreate(ctxbg, account, name, scope)
		tcheck(t, err, "create app password")
		return value, info
	}
	mail, _ := create("mjl", "phone", store.AppPasswordMail)
	cal, calInfo := create("mjl", "tablet", store.AppPasswordCalendar)
	both, _ := create("mjl", "laptop", store.AppPasswordBoth)
	system, _ := create("system", "phone", store.AppPasswordBoth)

	srv := httptest.NewServer(NewServer("/dav/card/", false))
	defer srv.Close()

	do := func(user, pass string) int {
		t.Helper()
		req, err := http.NewRequest("PROPFIND", srv.URL+"/dav/card/", nil)
		tcheck(t, err, "request")
		req.SetBasicAuth(user, pass)
		req.Header.Set("Depth", "0")
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		resp.Body.Close()
		return resp.StatusCode
	}
	expect := func(user, pass string, status int) {
		t.Helper()
		if got := do(user, pass); got != status {
			t.Fatalf("propfind as %s with %.9s: got %d, want %d", user, pass, got, status)
		}
	}

	// Scope calendar opens contacts too.
	expect("mjl@mox.example", cal, http.StatusMultiStatus)
	expect("mjl@mox.example", both, http.StatusMultiStatus)
	expect("mjl@mox.example", "testtest", http.StatusMultiStatus)
	// Mail only.
	expect("mjl@mox.example", mail, http.StatusUnauthorized)
	// Exact prefix, and the password is no app password.
	expect("mjl@mox.example", "EPAP_"+cal[len(store.AppPasswordPrefix):], http.StatusUnauthorized)
	expect("mjl@mox.example", store.AppPasswordPrefix+"testtest", http.StatusUnauthorized)
	// Of another account.
	expect("other@mox.example", cal, http.StatusUnauthorized)
	// System accounts refuse.
	expect("system@mox.example", system, http.StatusUnauthorized)

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "basic" && la.UserAgent == "tablet" && la.Result == store.AuthSuccess && la.Protocol == "carddav"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for app password sign-in")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "system", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Result == store.AuthSystemAccount && la.UserAgent == "phone"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for refused system account")
		}
		time.Sleep(20 * time.Millisecond)
	}

	tcheck(t, store.AppPasswordRemove(ctxbg, "mjl", calInfo.ID), "remove")
	expect("mjl@mox.example", cal, http.StatusUnauthorized)
}
