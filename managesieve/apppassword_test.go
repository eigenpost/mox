package managesieve

import (
	"crypto/tls"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mjl-/mox/store"
)

func TestAppPassword(t *testing.T) {
	setup(t)
	create := func(account, name string, scope store.AppPasswordScope) (string, store.AppPasswordInfo) {
		t.Helper()
		value, info, err := store.AppPasswordCreate(ctxbg, account, name, scope)
		tcheck(t, err, "create app password")
		t.Cleanup(func() {
			err := store.AppPasswordRemove(ctxbg, account, info.ID)
			if err != nil && !errors.Is(err, store.ErrAppPasswordUnknown) {
				t.Errorf("removing app password: %v", err)
			}
		})
		return value, info
	}
	mail, mailInfo := create("mjl", "phone", store.AppPasswordMail)
	cal, _ := create("mjl", "tablet", store.AppPasswordCalendar)
	both, _ := create("mjl", "laptop", store.AppPasswordBoth)
	system, _ := create("system", "phone", store.AppPasswordBoth)

	// From this machine, accepted without TLS on a listener that allows passwords without.
	tc := start(t, nil, true)
	tc.response()
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", mail)+`"`, `OK "authenticated"`)
	tc.close()

	// From elsewhere, TLS required.
	tc = startFrom(t, &tls.Config{Certificates: []tls.Certificate{fakeCert(t)}}, true, elsewhere)
	tc.response()
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", mail)+`"`, `NO (ENCRYPT-NEEDED) "tls required for app password"`)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", password)+`"`, `OK "authenticated"`)
	tc.close()

	tc, _ = startTLS(t)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", cal)+`"`, `NO "bad credentials"`)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", "EPAP_"+mail[len(store.AppPasswordPrefix):])+`"`, `NO "bad credentials"`)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", store.AppPasswordPrefix+password)+`"`, `NO "bad credentials"`)
	tc.cmdStatus(`AUTHENTICATE "PLAIN" "`+plain("system@mox.example", system)+`"`, "NO")
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", mail)+`"`, `OK "authenticated"`)
	tc.cmd(`LOGOUT`, `OK "bye"`)
	tc.close()

	tc, _ = startTLS(t)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", both)+`"`, `OK "authenticated"`)
	tc.cmd(`LOGOUT`, `OK "bye"`)
	tc.close()

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "plain" && la.UserAgent == "phone" && la.Result == store.AuthSuccess && la.Protocol == "managesieve"
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no login attempt for app password sign-in")
		}
		time.Sleep(20 * time.Millisecond)
	}

	tcheck(t, store.AppPasswordRemove(ctxbg, "mjl", mailInfo.ID), "remove")
	tc, _ = startTLS(t)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", mail)+`"`, `NO "bad credentials"`)
	tc.close()
}
