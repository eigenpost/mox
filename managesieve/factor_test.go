package managesieve

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/scram"
	"github.com/mjl-/mox/store"
)

// While the domain requires a second factor, the main password is refused; app
// passwords and tokens work.
func TestSecondFactorRequired(t *testing.T) {
	setup(t)
	_, access := identitySetup(t, "mjl", "mjl@mox.example")
	d := mox.Conf.Dynamic.Domains["mox.example"]
	d.SecondFactor = "required"
	mox.Conf.Dynamic.Domains["mox.example"] = d
	defer func() {
		d.SecondFactor = ""
		mox.Conf.Dynamic.Domains["mox.example"] = d
	}()
	app, info, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	defer func() {
		err := store.AppPasswordRemove(ctxbg, "mjl", info.ID)
		tcheck(t, err, "remove app password")
	}()

	tc, _ := startTLS(t)
	tc.cmdStatus(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", password)+`"`, "NO")
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", app)+`"`, `OK "authenticated"`)
	tc.cmd(`LOGOUT`, `OK "bye"`)
	tc.close()

	tc, _ = startTLS(t)
	tc.cmd(`AUTHENTICATE "XOAUTH2" "`+xoauth2("mjl@mox.example", access)+`"`, `OK "authenticated"`)
	tc.cmd(`LOGOUT`, `OK "bye"`)
	tc.close()

	// SCRAM completes, then the sign-in is refused.
	tc, _ = startTLS(t)
	sc := scram.NewClient(sha256.New, "mjl@mox.example", "", false, nil)
	clientFirst, err := sc.ClientFirst()
	tcheck(t, err, "scram client first")
	tc.write(fmt.Sprintf(`AUTHENTICATE "SCRAM-SHA-256" "%s"`+"\r\n", base64.StdEncoding.EncodeToString([]byte(clientFirst))))
	serverFirst, err := base64.StdEncoding.DecodeString(strings.Trim(tc.readLine(), `"`))
	tcheck(t, err, "decode server first")
	clientFinal, err := sc.ServerFirst(serverFirst, password)
	tcheck(t, err, "scram server first")
	tc.write(`"` + base64.StdEncoding.EncodeToString([]byte(clientFinal)) + `"` + "\r\n")
	l := tc.response()
	if last := l[len(l)-1]; !strings.HasPrefix(last, "NO ") {
		t.Fatalf("scram with the password: %q", last)
	}
	tc.close()

	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "mjl", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "plain" && la.Result == store.AuthFactorRequired && la.Protocol == "managesieve"
		}) && slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.AuthMech == "scram-sha-256" && la.Result == store.AuthFactorRequired
		}) {
			break
		} else if i == 100 {
			t.Fatalf("no factorrequired login attempts: %v", las)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
