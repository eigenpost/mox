package webapisrv

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/store"
)

// While the account's domain requires a second factor, the main password is
// refused for HTTP basic auth. Optional again, it works.
func TestSecondFactorRequired(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/webapisrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webapisrv/mox.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheckf(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheckf(t, err, "store close")
	}()
	defer store.Switchboard()()
	err = queue.Init()
	tcheckf(t, err, "queue init")
	defer queue.Shutdown()

	log := mlog.New("webapisrv", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheckf(t, err, "open account")
	err = acc.SetPassword(log, "test1234")
	tcheckf(t, err, "set password")
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
		acc.WaitClosed()
	}()

	mox.Conf.Static.Identity = &config.Identity{}
	defer func() { mox.Conf.Static.Identity = nil }()
	d := mox.Conf.Dynamic.Domains["mox.example"]
	setSecondFactor := func(v string) {
		d.SecondFactor = v
		mox.Conf.Dynamic.Domains["mox.example"] = d
	}
	defer setSecondFactor("")

	s := NewServer(100*1024, "/webapi/", false).(server)
	call := func(password string) int {
		t.Helper()
		body := url.Values{"request": {"{}"}}.Encode()
		r := httptest.NewRequest("POST", "/v0/SuppressionList", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("mjl@mox.example", password)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Result().StatusCode
	}

	setSecondFactor("required")
	tcompare(t, call("test1234"), http.StatusUnauthorized)
	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheckf(t, err, "create app password")
	tcompare(t, call(app), http.StatusUnauthorized)

	setSecondFactor("optional")
	tcompare(t, call("test1234"), http.StatusOK)

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheckf(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Protocol == "webapi" && la.AuthMech == "httpbasic" && la.Result == store.AuthFactorRequired
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no factorrequired login attempt: %v", las)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
