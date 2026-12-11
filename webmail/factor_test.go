package webmail

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

// While the account's domain requires a second factor, the main password doesn't
// open a webmail session. Optional again, it does.
func TestSecondFactorRequiredLogin(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/webmail/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webmail/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webmail/domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()

	log := mlog.New("webmail", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(log, "test1234")
	tcheck(t, err, "set password")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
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

	api := Webmail{maxMessageSize: 1024 * 1024, cookiePath: "/webmail/"}
	login := func(password string) {
		reqInfo := requestInfo{log, "mjl@mox.example", nil, "", httptest.NewRecorder(), &http.Request{RemoteAddr: "1.1.1.1:1234"}}
		ctx := context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)
		loginCookie := &http.Cookie{Name: "webmaillogin"}
		loginCookie.Value = api.LoginPrep(ctx)
		reqInfo.Request.Header = http.Header{"Cookie": []string{loginCookie.String()}}
		api.Login(ctx, loginCookie.Value, "mjl@mox.example", password)
	}

	setSecondFactor("required")
	tneedErrorCode(t, "user:loginFailed", func() { login("test1234") })
	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	tneedErrorCode(t, "user:loginFailed", func() { login(app) })

	setSecondFactor("optional")
	login("test1234")

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Protocol == "webmail" && la.AuthMech == "weblogin" && la.Result == store.AuthFactorRequired
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no factorrequired login attempt: %v", las)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
