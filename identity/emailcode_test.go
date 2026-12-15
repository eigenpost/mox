package identity

import (
	"context"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/store"
)

// mailbox catches the mail the identity service queues, codes and alerts, instead
// of queueing it.
type mailbox struct {
	t    *testing.T
	sent []sentCode
	fail bool
}

type sentCode struct {
	to, code, msg string // code is "" for an alert.
}

var codeRe = regexp.MustCompile(`\nYour code is ([0-9]{6})\r\n`)

func catchCodes(t *testing.T) *mailbox {
	mb := &mailbox{t: t}
	emailCodes.Lock()
	emailCodes.codes = map[string]emailCode{}
	emailCodes.sent = map[string][]time.Time{}
	emailCodes.Unlock()
	queueAdd = func(ctx context.Context, log mlog.Log, senderAccount string, msgFile *os.File, qml ...queue.Msg) error {
		if mb.fail {
			return io.ErrUnexpectedEOF
		}
		buf, err := io.ReadAll(io.NewSectionReader(msgFile, 0, 1<<20))
		tcheck(t, err, "read message")
		if len(qml) != 1 {
			t.Fatalf("%d recipients", len(qml))
		}
		code := ""
		if m := codeRe.FindStringSubmatch(string(buf)); m != nil {
			code = m[1]
		}
		mb.sent = append(mb.sent, sentCode{qml[0].Recipient().String(), code, string(buf)})
		return nil
	}
	t.Cleanup(func() { queueAdd = queue.Add })
	return mb
}

func (mb *mailbox) last() sentCode {
	mb.t.Helper()
	for i := len(mb.sent) - 1; i >= 0; i-- {
		if mb.sent[i].code != "" {
			return mb.sent[i]
		}
	}
	mb.t.Fatalf("no code sent")
	return sentCode{}
}

// wrongCode returns a code that isn't code.
func wrongCode(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func TestEmailFactor(t *testing.T) {
	defer setup(t)()
	mb := catchCodes(t)
	c := newTClient(t)
	now := time.Now()
	TimeNow = func() time.Time { return now }
	advance := func(d time.Duration) { now = now.Add(d) }

	_, access, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")
	post := func(path string, kv ...string) tresponse {
		return c.post(path, append([]string{"access_token", access}, kv...)...)
	}

	// The account's own addresses can't take its codes; a malformed one neither.
	expectErr(t, post("/identity/factors/email/begin", "address", "alice@example.org"), http.StatusBadRequest, "invalid_address", "")
	expectErr(t, post("/identity/factors/email/begin", "address", "not an address"), http.StatusBadRequest, "invalid_address", "")
	if len(mb.sent) != 0 {
		t.Fatalf("code sent for a refused address")
	}

	// A send that fails isn't counted: the person can try again at once.
	mb.fail = true
	expectErr(t, post("/identity/factors/email/begin", "address", "alice@example.net"), http.StatusInternalServerError, "server_error", "")
	mb.fail = false

	// Adding: a code to the address, a wrong code, then the right one.
	r := post("/identity/factors/email/begin", "address", "alice@example.net")
	expectStatus(t, r, http.StatusOK)
	enroll := r.str("enroll_token")
	sc := mb.last()
	if sc.to != "alice@example.net" || !strings.Contains(sc.msg, "Subject: Your verification code\r\n") || !strings.Contains(sc.msg, "From: \"Mail\" <noreply@") {
		t.Fatalf("message to %s: %q", sc.to, sc.msg)
	}
	expectErr(t, post("/identity/factors/email/finish", "enroll_token", enroll, "code", wrongCode(sc.code)), http.StatusBadRequest, "invalid_code", "")
	r = post("/identity/factors/email/finish", "enroll_token", enroll, "code", sc.code)
	expectStatus(t, r, http.StatusCreated)
	if r.str("type") != "email" || r.str("name") != "a***@example.net" || r.body["recovery_codes"] != nil {
		t.Fatalf("finish %v", r.body)
	}
	// With an email factor, alerts go to it: someone in the mailbox could delete them there.
	if a := mb.sent[len(mb.sent)-1]; a.to != "alice@example.net" || a.code != "" || !strings.Contains(a.msg, "Subject: Second factor added\r\n") {
		t.Fatalf("alert to %s: %q", a.to, a.msg)
	}
	// The code worked once.
	expectErr(t, post("/identity/factors/email/finish", "enroll_token", enroll, "code", sc.code), http.StatusBadRequest, "invalid_request", "")

	// One per account.
	advance(time.Minute)
	expectErr(t, post("/identity/factors/email/begin", "address", "other@example.net"), http.StatusConflict, "exists", "")

	// Sign-in: the factor is offered with its hint; the code goes to it and signs in.
	password := func() tresponse {
		return c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", testPassword, "user_agent", "Firefox")
	}
	r = password()
	expectErr(t, r, http.StatusUnauthorized, "factor_required", "")
	if l, _ := r.body["factors"].([]any); !slices.Contains(l, any("email")) || r.str("email_hint") != "a***@example.net" {
		t.Fatalf("factor_required %v", r.body)
	}
	ft := r.str("factor_token")
	// A code from before (the enrollment's) doesn't work for the sign-in.
	expectErr(t, c.post("/identity/token", "grant_type", "factor", "factor_token", ft, "method", "email", "code", sc.code), http.StatusBadRequest, "invalid_grant", "factor")
	advance(time.Minute)
	expectStatus(t, c.post("/identity/token", "grant_type", "factor_email", "factor_token", ft), http.StatusNoContent)
	code := mb.last().code
	// Within the minute, no other code.
	r = c.post("/identity/token", "grant_type", "factor_email", "factor_token", ft)
	expectErr(t, r, http.StatusTooManyRequests, "too_many_codes", "")
	r = c.post("/identity/token", "grant_type", "factor", "factor_token", ft, "method", "email", "code", code)
	claims := tokenClaims(t, r)
	if !slices.Equal(claims.AMR, []string{"pwd", "email"}) {
		t.Fatalf("amr %v", claims.AMR)
	}
	if f, ok, err := emailFactor(ctxbg, "alice"); err != nil || !ok || f.LastUsed.IsZero() {
		t.Fatalf("last use not recorded: %v %v %v", f, ok, err)
	}

	// An expired code is refused.
	r = password()
	ft = r.str("factor_token")
	advance(time.Minute)
	expectStatus(t, c.post("/identity/token", "grant_type", "factor_email", "factor_token", ft), http.StatusNoContent)
	code = mb.last().code
	saved := now
	now = now.Add(emailCodeLifetime + time.Second)
	expectErr(t, c.post("/identity/token", "grant_type", "factor", "factor_token", ft, "method", "email", "code", code), http.StatusBadRequest, "invalid_grant", "credentials")
	now = saved

	// Five codes an hour: the sixth waits.
	emailCodes.Lock()
	emailCodes.sent["alice"] = nil
	emailCodes.Unlock()
	for i := 0; i < emailCodesPerHour; i++ {
		advance(time.Minute)
		expectStatus(t, post("/identity/factors/verify/email"), http.StatusNoContent)
	}
	advance(time.Minute)
	r = post("/identity/factors/verify/email")
	expectErr(t, r, http.StatusTooManyRequests, "too_many_codes", "")

	// Verifying with the email code, once. A new session: the hour outlived the token.
	advance(time.Hour)
	_, access, _, err = NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")
	expectStatus(t, post("/identity/factors/verify/email"), http.StatusNoContent)
	code = mb.last().code
	expectErr(t, post("/identity/factors/verify", "method", "email", "code", wrongCode(code)), http.StatusBadRequest, "invalid_code", "")
	expectStatus(t, post("/identity/factors/verify", "method", "email", "code", code), http.StatusNoContent)
	expectErr(t, post("/identity/factors/verify", "method", "email", "code", code), http.StatusBadRequest, "invalid_code", "")

	// Bob has no email factor: nothing to send to.
	_, bobAccess, _, err := NewSession(ctxbg, "webmail", "bob", "bob@example.org", "", "")
	tcheck(t, err, "bob session")
	expectErr(t, c.post("/identity/factors/verify/email", "access_token", bobAccess), http.StatusConflict, "no_email_factor", "")
}

func TestResetCheck(t *testing.T) {
	defer setup(t)()
	mb := catchCodes(t)
	c := newTClient(t)
	t0 := time.Now().Truncate(30 * time.Second)
	TimeNow = func() time.Time { return t0 }
	check := func(kv ...string) tresponse {
		return c.post("/identity/reset/check", kv...)
	}

	// Only clients.
	expectStatus(t, c.postAs("webmail", "wrong", "/identity/reset/check", "address", "alice@example.org"), http.StatusUnauthorized)
	// Unknown address.
	expectErr(t, check("address", "nobody@example.org"), http.StatusNotFound, "not_found", "")
	// No factor: nothing to check.
	expectStatus(t, check("address", "alice@example.org"), http.StatusNoContent)

	// Only an email code: the reset link reached that inbox, so an administrator resets.
	_, access, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")
	r := c.post("/identity/factors/email/begin", "access_token", access, "address", "alice@example.net")
	expectStatus(t, r, http.StatusOK)
	expectStatus(t, c.post("/identity/factors/email/finish", "access_token", access, "enroll_token", r.str("enroll_token"), "code", mb.last().code), http.StatusCreated)
	expectErr(t, check("address", "alice@example.org"), http.StatusConflict, "needs_administrator", "")
	expectErr(t, check("address", "alice@example.org", "code", "123456"), http.StatusConflict, "needs_administrator", "")

	// With an authenticator app: a code is required, a wrong one refused, a right one passes once.
	secret, fr := enrollTOTP(t, c, access, "Phone")
	step := t0.Unix() / 30
	expectErr(t, check("address", "alice@example.org"), http.StatusConflict, "code_required", "")
	expectErr(t, check("address", "alice@example.org", "code", totpCode(secret, step+3)), http.StatusBadRequest, "invalid_code", "")
	expectStatus(t, check("address", "alice@example.org", "code", totpCode(secret, step+1)), http.StatusNoContent)
	expectErr(t, check("address", "alice@example.org", "code", totpCode(secret, step+1)), http.StatusBadRequest, "invalid_code", "")

	// An email code never counts, even a fresh one for the account. (A minute later:
	// one code a minute.)
	TimeNow = func() time.Time { return t0.Add(time.Minute) }
	expectStatus(t, c.post("/identity/factors/verify/email", "access_token", access), http.StatusNoContent)
	expectErr(t, check("address", "alice@example.org", "code", mb.last().code), http.StatusBadRequest, "invalid_code", "")

	// A recovery code is used up.
	codes, _ := fr.body["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("recovery codes %v", fr.body)
	}
	expectStatus(t, check("address", "alice@example.org", "code", codes[0].(string)), http.StatusNoContent)
	expectErr(t, check("address", "alice@example.org", "code", codes[0].(string)), http.StatusBadRequest, "invalid_code", "")
	if n, err := store.RecoveryCodesLeft(ctxbg, "alice"); err != nil || n != 9 {
		t.Fatalf("recovery codes left %d %v", n, err)
	}
}
