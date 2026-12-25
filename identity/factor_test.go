package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"xmjl.nl/bstore"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/moxio"
	"github.com/mjl-/mox/store"
)

const testOrigin = "https://mail.example.org"

func TestTOTPCode(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, last 6 of the 8 digits.
	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		t    int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		if c := totpCode(secret, v.t/30); c != v.code {
			t.Fatalf("time %d: code %s, want %s", v.t, c, v.code)
		}
	}

	now := time.Unix(1234567890, 0)
	step := now.Unix() / 30
	for d := int64(-1); d <= 1; d++ {
		if s, ok := totpMatch(secret, totpCode(secret, step+d), now); !ok || s != step+d {
			t.Fatalf("drift %d: not accepted", d)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := totpMatch(secret, totpCode(secret, step+d), now); ok {
			t.Fatalf("drift %d accepted", d)
		}
	}
	code := totpCode(secret, step)
	if _, ok := totpMatch(secret, code[:3]+" "+code[3:], now); !ok {
		t.Fatalf("code with space refused")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := totpMatch(secret, bad, now); ok {
			t.Fatalf("code %q accepted", bad)
		}
	}

	if _, err := parseTOTPSecret(" gezd gnbv gy3t qojq gezd gnbv gy3t qojq= "); err != nil {
		t.Fatalf("parsing secret: %v", err)
	}
	if _, err := parseTOTPSecret("GEZDGNBV"); err == nil {
		t.Fatalf("short secret accepted")
	}
	uri := totpURI("example.org", "alice@example.org", secret)
	if uri != "otpauth://totp/example.org:alice@example.org?issuer=example.org&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Fatalf("uri %s", uri)
	}
}

func TestRecoveryCodes(t *testing.T) {
	const vector = "e7e8b89c2721d290cc5f55425491ecd6831355e91063f20b39c22f9ec6a71f91"
	for _, c := range []string{"ABCDEFGHIJKLMNOP", " abcdefghijklmnop\n"} {
		if h := store.RecoveryCodeHash(c); h != vector {
			t.Fatalf("hash of %q: %s", c, h)
		}
	}
	codes, hashes, err := newRecoveryCodes()
	tcheck(t, err, "new codes")
	if len(codes) != 10 || len(hashes) != 10 {
		t.Fatalf("%d codes", len(codes))
	}
	for i, c := range codes {
		if len(c) != 16 || strings.ToUpper(c) != c || store.RecoveryCodeHash(c) != hashes[i] {
			t.Fatalf("code %q", c)
		}
	}
}

func TestSealSecret(t *testing.T) {
	defer setup(t)()
	sealed, err := sealSecret("alice", []byte("secret"))
	tcheck(t, err, "seal")
	if strings.Contains(string(sealed), "secret") {
		t.Fatalf("not sealed")
	}
	buf, err := openSecret("alice", sealed)
	tcheck(t, err, "open")
	if string(buf) != "secret" {
		t.Fatalf("opened %q", buf)
	}
	if _, err := openSecret("bob", sealed); err == nil {
		t.Fatalf("opened as other account")
	}
	// Key kept over a restart.
	factorKey.aead = nil
	tcheck(t, Init(ctxbg), "init")
	_, err = openSecret("alice", sealed)
	tcheck(t, err, "open after restart")
}

// tresponse is a response of the identity endpoints.
type tresponse struct {
	status int
	body   map[string]any
	list   []any
}

func (r tresponse) str(k string) string {
	s, _ := r.body[k].(string)
	return s
}

type tclient struct {
	t   *testing.T
	srv *httptest.Server
}

func newTClient(t *testing.T) *tclient {
	srv := httptest.NewServer(Handler(false))
	t.Cleanup(srv.Close)
	return &tclient{t, srv}
}

func (c *tclient) post(path string, kv ...string) tresponse {
	return c.postAs("webmail", testSecret, path, kv...)
}

func (c *tclient) postAs(id, secret, path string, kv ...string) tresponse {
	t := c.t
	t.Helper()
	form := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	req, err := http.NewRequest("POST", c.srv.URL+path, strings.NewReader(form.Encode()))
	tcheck(t, err, "request")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	resp, err := http.DefaultClient.Do(req)
	tcheck(t, err, "do")
	defer resp.Body.Close()
	r := tresponse{status: resp.StatusCode}
	if resp.Header.Get("Content-Type") == "application/json" {
		var v any
		tcheck(t, json.NewDecoder(resp.Body).Decode(&v), "decode")
		switch x := v.(type) {
		case map[string]any:
			r.body = x
		case []any:
			r.list = x
		}
	}
	return r
}

func expectErr(t *testing.T, r tresponse, status int, code, reason string) {
	t.Helper()
	if r.status != status || r.str("error") != code || r.str("reason") != reason {
		t.Fatalf("got %d %v, want %d %s %s", r.status, r.body, status, code, reason)
	}
}

func expectStatus(t *testing.T, r tresponse, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("got %d %v %v, want %d", r.status, r.body, r.list, status)
	}
}

// tokenClaims returns the claims of an access token in a token response.
func tokenClaims(t *testing.T, r tresponse) Claims {
	t.Helper()
	expectStatus(t, r, http.StatusOK)
	c, err := verifyToken(r.str("access_token"))
	tcheck(t, err, "verify access token")
	return c
}

// enrollTOTP adds an authenticator app with the access token, at time now, and
// returns its secret and the response.
func enrollTOTP(t *testing.T, c *tclient, access, name string) ([]byte, tresponse) {
	t.Helper()
	r := c.post("/identity/factors/totp/begin", "access_token", access)
	expectStatus(t, r, http.StatusOK)
	secret, err := parseTOTPSecret(r.str("secret"))
	tcheck(t, err, "parse secret")
	token := r.str("enroll_token")
	r = c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", token, "code", totpCode(secret, TimeNow().Unix()/30), "name", name)
	expectStatus(t, r, http.StatusCreated)
	return secret, r
}

func setOrigins(origins ...string) {
	cl := mox.Conf.Static.Identity.Clients["webmail"]
	cl.Origins = origins
	mox.Conf.Static.Identity.Clients["webmail"] = cl
}

// setSecondFactor sets SecondFactor for example.org.
func setSecondFactor(t *testing.T, v string) {
	t.Helper()
	d := mox.Conf.Dynamic.Domains["example.org"]
	d.SecondFactor = v
	mox.Conf.Dynamic.Domains["example.org"] = d
}

// inboxSubjects returns the subjects of messages in an account's Inbox, lower
// case.
func inboxSubjects(t *testing.T, account string) []string {
	t.Helper()
	acc, err := store.OpenAccount(log, account, false)
	tcheck(t, err, "open account")
	defer acc.Close()
	var l []string
	err = acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
		mb, err := bstore.QueryTx[store.Mailbox](tx).FilterNonzero(store.Mailbox{Name: "Inbox"}).Get()
		if err != nil {
			return err
		}
		return bstore.QueryTx[store.Message](tx).FilterNonzero(store.Message{MailboxID: mb.ID}).FilterEqual("Expunged", false).ForEach(func(m store.Message) error {
			l = append(l, strings.ToLower(m.SubjectBase))
			return nil
		})
	})
	tcheck(t, err, "list inbox")
	return l
}

func expectAlert(t *testing.T, account, subject string) {
	t.Helper()
	if l := inboxSubjects(t, account); !slices.Contains(l, strings.ToLower(subject)) {
		t.Fatalf("no alert %q for %s, inbox has %v", subject, account, l)
	}
}

// expectAlertFrom checks the alert's From header too.
func expectAlertFrom(t *testing.T, account, subject, from string) {
	t.Helper()
	expectAlert(t, account, subject)
	acc, err := store.OpenAccount(log, account, false)
	tcheck(t, err, "open account")
	defer acc.Close()
	var froms []string
	err = acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
		return bstore.QueryTx[store.Message](tx).FilterEqual("Expunged", false).ForEach(func(m store.Message) error {
			if !strings.EqualFold(m.SubjectBase, subject) {
				return nil
			}
			msgr := acc.MessageReader(m)
			defer msgr.Close()
			p, err := message.Parse(log.Logger, false, msgr)
			if err != nil {
				return err
			}
			h, err := p.Header()
			if err != nil {
				return err
			}
			froms = append(froms, h.Get("From"))
			return nil
		})
	})
	tcheck(t, err, "read alerts")
	if !slices.Contains(froms, from) {
		t.Fatalf("alert %q from %v, want %s", subject, froms, from)
	}
}

// expectAlertSays checks that an alert's text holds want.
func expectAlertSays(t *testing.T, account, subject, want string) {
	t.Helper()
	acc, err := store.OpenAccount(log, account, false)
	tcheck(t, err, "open account")
	defer acc.Close()
	var texts []string
	err = acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
		return bstore.QueryTx[store.Message](tx).FilterEqual("Expunged", false).ForEach(func(m store.Message) error {
			if !strings.EqualFold(m.SubjectBase, subject) {
				return nil
			}
			msgr := acc.MessageReader(m)
			defer msgr.Close()
			buf, err := io.ReadAll(&moxio.AtReader{R: msgr})
			if err != nil {
				return err
			}
			texts = append(texts, string(buf))
			return nil
		})
	})
	tcheck(t, err, "read alerts")
	for _, s := range texts {
		if strings.Contains(s, want) {
			return
		}
	}
	t.Fatalf("no alert %q saying %q, have %q", subject, want, texts)
}

func TestFactorTOTPFlow(t *testing.T) {
	defer setup(t)()
	c := newTClient(t)
	t0 := time.Now().Truncate(30 * time.Second)
	TimeNow = func() time.Time { return t0 }

	password := func(user string) tresponse {
		return c.post("/identity/token", "grant_type", "password", "username", user, "password", testPassword, "user_agent", "Firefox")
	}

	// Without a factor: tokens, password only, and an alert for the new device.
	r := password("alice@example.org")
	claims := tokenClaims(t, r)
	if !slices.Equal(claims.AMR, []string{"pwd"}) || claims.Setup || r.body["setup"] != nil {
		t.Fatalf("claims %#v, body %v", claims, r.body)
	}
	access := r.str("access_token")
	expectAlert(t, "alice", "New sign-in to your account")
	n := len(inboxSubjects(t, "alice"))
	// The same device again: no alert.
	tokenClaims(t, password("alice@example.org"))
	if l := inboxSubjects(t, "alice"); len(l) != n {
		t.Fatalf("alert for known device: %v", l)
	}

	// An enroll token ends at the fifth wrong code.
	r = c.post("/identity/factors/totp/begin", "access_token", access)
	expectStatus(t, r, http.StatusOK)
	xsecret, err := parseTOTPSecret(r.str("secret"))
	tcheck(t, err, "secret")
	xenroll := r.str("enroll_token")
	xstep := t0.Unix() / 30
	for i := 0; i < 5; i++ {
		expectErr(t, c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", xenroll, "code", totpCode(xsecret, xstep+3), "name", "Phone"), http.StatusBadRequest, "invalid_code", "")
	}
	expectErr(t, c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", xenroll, "code", totpCode(xsecret, xstep), "name", "Phone"), http.StatusBadRequest, "invalid_request", "")

	// Enrolling: a wrong code, then the right one. The first factor brings recovery
	// codes.
	r = c.post("/identity/factors/totp/begin", "access_token", access)
	expectStatus(t, r, http.StatusOK)
	if !strings.HasPrefix(r.str("uri"), "otpauth://totp/example.org:alice@example.org?") {
		t.Fatalf("uri %s", r.str("uri"))
	}
	secret, err := parseTOTPSecret(r.str("secret"))
	tcheck(t, err, "secret")
	enroll := r.str("enroll_token")
	step := t0.Unix() / 30
	wrong := totpCode(secret, step+3)
	expectErr(t, c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", enroll, "code", wrong, "name", "Phone"), http.StatusBadRequest, "invalid_code", "")
	// Bad name.
	expectErr(t, c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", enroll, "code", totpCode(secret, step), "name", ""), http.StatusBadRequest, "invalid_request", "")
	// An enroll token is bound to its account.
	_, bobAccess, _, err := NewSession(ctxbg, "webmail", "bob", "bob@example.org", "", "")
	tcheck(t, err, "bob session")
	expectErr(t, c.post("/identity/factors/totp/finish", "access_token", bobAccess, "enroll_token", enroll, "code", totpCode(secret, step), "name", "Phone"), http.StatusBadRequest, "invalid_request", "")
	r = c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", enroll, "code", totpCode(secret, step), "name", "Phone")
	expectStatus(t, r, http.StatusCreated)
	codes, _ := r.body["recovery_codes"].([]any)
	if len(codes) != 10 || r.str("type") != "totp" || r.str("name") != "Phone" || r.body["lastUsed"] != nil {
		t.Fatalf("finish %v", r.body)
	}
	recovery := codes[0].(string)
	// Single use.
	expectErr(t, c.post("/identity/factors/totp/finish", "access_token", access, "enroll_token", enroll, "code", totpCode(secret, step), "name", "Phone"), http.StatusBadRequest, "invalid_request", "")
	expectAlert(t, "alice", "Second factor added")
	// The alert names the device the session signed in from.
	expectAlertSays(t, "alice", "Second factor added", "Device: Firefox")

	// A second one: no new recovery codes.
	secret2, r := enrollTOTP(t, c, access, "Tablet")
	if r.body["recovery_codes"] != nil {
		t.Fatalf("recovery codes on second factor")
	}
	r = c.post("/identity/factors/list", "access_token", access)
	expectStatus(t, r, http.StatusOK)
	if l, _ := r.body["factors"].([]any); len(l) != 2 || r.body["recoveryCodesLeft"] != float64(10) {
		t.Fatalf("list %v", r.body)
	}

	// The password now asks for the factor.
	r = password("alice@example.org")
	expectErr(t, r, http.StatusUnauthorized, "factor_required", "")
	if f, _ := r.body["factors"].([]any); len(f) != 2 || f[0] != "totp" || f[1] != "recovery" || r.body["passkey_options"] != nil {
		t.Fatalf("factor required %v", r.body)
	}
	ft := r.str("factor_token")
	// A wrong password still says credentials.
	expectErr(t, c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", "wrong"), http.StatusBadRequest, "invalid_grant", "credentials")

	factor := func(token, method, code string) tresponse {
		return c.post("/identity/token", "grant_type", "factor", "factor_token", token, "method", method, "code", code)
	}

	// Four wrong codes are survived, the fifth ends the token.
	for i := 0; i < 4; i++ {
		expectErr(t, factor(ft, "totp", wrong), http.StatusBadRequest, "invalid_grant", "factor")
	}
	mox.LimitersInit() // Wrong codes count like wrong passwords, don't hit the limit here.
	expectErr(t, factor(ft, "totp", wrong), http.StatusBadRequest, "invalid_grant", "factor")
	expectErr(t, factor(ft, "totp", totpCode(secret, step+1)), http.StatusBadRequest, "invalid_grant", "credentials")

	// A code of either app, with a step of drift. The code is used once.
	t1 := t0.Add(5 * time.Minute)
	TimeNow = func() time.Time { return t1 }
	step1 := t1.Unix() / 30
	ft = password("alice@example.org").str("factor_token")
	r = factor(ft, "totp", totpCode(secret2, step1-1))
	claims = tokenClaims(t, r)
	if !slices.Equal(claims.AMR, []string{"pwd", "otp"}) || r.str("email") != "alice@example.org" {
		t.Fatalf("claims %#v", claims)
	}
	// The factor token is used up.
	expectErr(t, factor(ft, "totp", totpCode(secret2, step1)), http.StatusBadRequest, "invalid_grant", "credentials")
	// The same code again, and an older one: refused.
	ft = password("alice@example.org").str("factor_token")
	expectErr(t, factor(ft, "totp", totpCode(secret2, step1-1)), http.StatusBadRequest, "invalid_grant", "factor")
	r = factor(ft, "totp", totpCode(secret2, step1))
	tokenClaims(t, r)

	// The refresh keeps the methods.
	r = c.post("/identity/token", "grant_type", "refresh_token", "refresh_token", r.str("refresh_token"))
	if claims := tokenClaims(t, r); !slices.Equal(claims.AMR, []string{"pwd", "otp"}) {
		t.Fatalf("refreshed amr %v", claims.AMR)
	}

	// A factor token of another client.
	ft = password("alice@example.org").str("factor_token")
	expectErr(t, c.postAs("other", otherSecret, "/identity/token", "grant_type", "factor", "factor_token", ft, "method", "totp", "code", totpCode(secret, step1+1)), http.StatusBadRequest, "invalid_grant", "credentials")
	// Expired after 5 minutes.
	ft = password("alice@example.org").str("factor_token")
	TimeNow = func() time.Time { return t1.Add(5*time.Minute + time.Second) }
	expectErr(t, factor(ft, "totp", totpCode(secret, step1+1)), http.StatusBadRequest, "invalid_grant", "credentials")
	TimeNow = func() time.Time { return t1 }

	// Recovery code, once.
	ft = password("alice@example.org").str("factor_token")
	r = factor(ft, "recovery", " "+strings.ToLower(recovery)+" ")
	if claims := tokenClaims(t, r); !slices.Equal(claims.AMR, []string{"pwd", "rec"}) {
		t.Fatalf("amr %v", claims.AMR)
	}
	ft = password("alice@example.org").str("factor_token")
	expectErr(t, factor(ft, "recovery", recovery), http.StatusBadRequest, "invalid_grant", "factor")
	r = c.post("/identity/factors/list", "access_token", access)
	if r.body["recoveryCodesLeft"] != float64(9) {
		t.Fatalf("list %v", r.body)
	}

	// Regenerating replaces them all.
	r = c.post("/identity/factors/recovery", "access_token", access)
	expectStatus(t, r, http.StatusOK)
	if l, _ := r.body["codes"].([]any); len(l) != 10 {
		t.Fatalf("codes %v", r.body)
	}
	ft = password("alice@example.org").str("factor_token")
	expectErr(t, factor(ft, "recovery", codes[1].(string)), http.StatusBadRequest, "invalid_grant", "factor")

	// Bad requests.
	expectErr(t, c.post("/identity/token", "grant_type", "factor", "factor_token", ft, "method", "sms", "code", "1"), http.StatusBadRequest, "invalid_request", "")
	expectErr(t, c.post("/identity/token", "grant_type", "factor", "factor_token", ft, "method", "totp"), http.StatusBadRequest, "invalid_request", "")

	// Removing: another account's id is unknown; in an optional domain the last
	// factor can go, and the recovery codes with it.
	r = c.post("/identity/factors/list", "access_token", access)
	l := r.body["factors"].([]any)
	id0 := int64(l[0].(map[string]any)["id"].(float64))
	id1 := int64(l[1].(map[string]any)["id"].(float64))
	if l[0].(map[string]any)["lastUsed"] != nil || l[1].(map[string]any)["lastUsed"] == nil {
		t.Fatalf("last used %v", l)
	}
	expectErr(t, c.post("/identity/factors/remove", "access_token", bobAccess, "id", itoa(id0)), http.StatusNotFound, "not_found", "")
	expectStatus(t, c.post("/identity/factors/remove", "access_token", access, "id", itoa(id0)), http.StatusNoContent)
	expectAlert(t, "alice", "Second factor removed")
	expectStatus(t, c.post("/identity/factors/remove", "access_token", access, "id", itoa(id1)), http.StatusNoContent)
	if n, err := store.RecoveryCodesLeft(ctxbg, "alice"); err != nil || n != 0 {
		t.Fatalf("recovery codes left %d %v", n, err)
	}
	tokenClaims(t, password("alice@example.org"))

	// Wrong codes were recorded as failed login attempts.
	las, err := store.LoginAttemptList(ctxbg, "alice", 0)
	tcheck(t, err, "login attempts")
	if !slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
		return la.AuthMech == "totp" && la.Result == store.AuthBadFactor && la.UserAgent == "Firefox"
	}) || !slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
		return la.AuthMech == "password" && la.Result == store.AuthFactorAsked
	}) {
		t.Fatalf("login attempts %v", las)
	}
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Wrong codes count against the visitor's limits.
func TestFactorLimits(t *testing.T) {
	defer setup(t)()
	c := newTClient(t)
	_, access, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")
	secret, _ := enrollTOTP(t, c, access, "Phone")
	wrong := totpCode(secret, TimeNow().Unix()/30+5)
	var limited bool
	for i := 0; i < 20 && !limited; i++ {
		r := c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", testPassword)
		if r.status == http.StatusTooManyRequests {
			limited = true
			break
		}
		r = c.post("/identity/token", "grant_type", "factor", "factor_token", r.str("factor_token"), "method", "totp", "code", wrong)
		limited = r.status == http.StatusTooManyRequests
	}
	if !limited {
		t.Fatalf("wrong codes never hit the limit")
	}
}

// authenticator is a software passkey authenticator: ES256, discoverable, with
// user verification.
type authenticator struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
	handle []byte
	rpID   string
	count  uint32
	noUV   bool
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newAuthenticator(t *testing.T) *authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tcheck(t, err, "key")
	id := make([]byte, 16)
	_, err = rand.Read(id)
	tcheck(t, err, "random")
	return &authenticator{t: t, key: key, credID: id}
}

func (a *authenticator) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	buf := append([]byte{}, h[:]...)
	flags := byte(0x01) // UP
	if !a.noUV {
		flags |= 0x04
	}
	if attested {
		flags |= 0x40
	}
	buf = append(buf, flags)
	buf = binary.BigEndian.AppendUint32(buf, a.count)
	if attested {
		buf = append(buf, make([]byte, 16)...) // AAGUID
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(a.credID)))
		buf = append(buf, a.credID...)
		point, err := a.key.PublicKey.Bytes() // Uncompressed: 4, X, Y.
		tcheck(a.t, err, "public key")
		x, y := point[1:33], point[33:]
		cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		tcheck(a.t, err, "cose key")
		buf = append(buf, cose...)
	}
	return buf
}

// options returns the publicKey options of a creation or assertion.
func options(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("no options: %v", v)
	}
	pk, ok := m["publicKey"].(map[string]any)
	if !ok {
		t.Fatalf("no publicKey in options: %v", m)
	}
	return pk
}

// create answers a registration with attestation "none".
func (a *authenticator) create(opts any, origin string) string {
	t := a.t
	pk := options(t, opts)
	a.rpID = pk["rp"].(map[string]any)["id"].(string)
	uid, err := base64.RawURLEncoding.DecodeString(pk["user"].(map[string]any)["id"].(string))
	tcheck(t, err, "user id")
	a.handle = uid
	if sel, _ := pk["authenticatorSelection"].(map[string]any); sel["userVerification"] != "required" || sel["residentKey"] != "required" || pk["attestation"] != "none" {
		t.Fatalf("creation options %v", pk)
	}
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": pk["challenge"], "origin": origin, "crossOrigin": false})
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(a.rpID, true)})
	tcheck(t, err, "attestation object")
	resp, _ := json.Marshal(map[string]any{
		"id":    b64u(a.credID),
		"rawId": b64u(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"attestationObject": b64u(att),
			"transports":        []string{"internal"},
		},
	})
	return string(resp)
}

// get answers an assertion, signing with key (the authenticator's if nil).
func (a *authenticator) get(opts any, origin string, key *ecdsa.PrivateKey) string {
	t := a.t
	pk := options(t, opts)
	if pk["userVerification"] != "required" {
		t.Fatalf("assertion options %v", pk)
	}
	rpID, _ := pk["rpId"].(string)
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": pk["challenge"], "origin": origin, "crossOrigin": false})
	ad := a.authData(rpID, false)
	h := sha256.Sum256(cd)
	if key == nil {
		key = a.key
	}
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	tcheck(t, err, "sign")
	resp, _ := json.Marshal(map[string]any{
		"id":    b64u(a.credID),
		"rawId": b64u(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"authenticatorData": b64u(ad),
			"signature":         b64u(sig),
			"userHandle":        b64u(a.handle),
		},
	})
	return string(resp)
}

func TestPasskey(t *testing.T) {
	defer setup(t)()
	setOrigins(testOrigin, "https://webmail.example.net:8443")
	c := newTClient(t)

	_, access, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")

	// Relying party id and origin are checked against the client's origins.
	for _, v := range [][2]string{
		{"example.org", "https://other.example.org"}, // Origin not configured.
		{"other.org", testOrigin},                    // Not a parent of the host.
		{"ample.org", testOrigin},                    // Not on a label boundary.
		{"example.org", "http://mail.example.org"},   // Not https.
		{"", testOrigin},
		{"mail.example.org:443", testOrigin},
	} {
		expectErr(t, c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", v[0], "origin", v[1]), http.StatusBadRequest, "invalid_request", "")
	}
	// Another client has no origins.
	_, otherAccess, _, err := NewSession(ctxbg, "other", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")
	expectErr(t, c.postAs("other", otherSecret, "/identity/factors/passkey/begin", "access_token", otherAccess, "rp_id", "example.org", "origin", testOrigin), http.StatusBadRequest, "invalid_request", "")
	// With a port, the host decides.
	expectStatus(t, c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.net", "origin", "https://webmail.example.net:8443"), http.StatusOK)

	// Registration, with the parent domain as relying party id.
	ak := newAuthenticator(t)
	r := c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
	expectStatus(t, r, http.StatusOK)
	enroll := r.str("enroll_token")
	cred := ak.create(r.body["options"], testOrigin)
	// Another origin than at the start.
	expectErr(t, c.post("/identity/factors/passkey/finish", "access_token", access, "enroll_token", enroll, "credential", cred, "origin", "https://webmail.example.net:8443", "name", "Laptop"), http.StatusBadRequest, "invalid_credential", "")
	r = c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
	enroll = r.str("enroll_token")
	// Signed for another origin.
	expectErr(t, c.post("/identity/factors/passkey/finish", "access_token", access, "enroll_token", enroll, "credential", ak.create(r.body["options"], "https://evil.example.org"), "origin", testOrigin, "name", "Laptop"), http.StatusBadRequest, "invalid_credential", "")
	r = c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
	r = c.post("/identity/factors/passkey/finish", "access_token", access, "enroll_token", r.str("enroll_token"), "credential", ak.create(r.body["options"], testOrigin), "origin", testOrigin, "name", "Laptop")
	expectStatus(t, r, http.StatusCreated)
	// A passkey makes no recovery codes.
	if r.str("type") != "passkey" || r.body["recovery_codes"] != nil {
		t.Fatalf("finish %v", r.body)
	}
	if n, err := store.RecoveryCodesLeft(ctxbg, "alice"); err != nil || n != 0 {
		t.Fatalf("recovery codes left %d %v", n, err)
	}
	expectAlertFrom(t, "alice", "Second factor added", `"Mail" <noreply@`+mox.Conf.Static.HostnameDomain.ASCII+`>`)
	// The same credential again: refused, and excluded in the options.
	r = c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
	if ex, _ := options(t, r.body["options"])["excludeCredentials"].([]any); len(ex) != 1 {
		t.Fatalf("exclude %v", r.body["options"])
	}
	expectErr(t, c.post("/identity/factors/passkey/finish", "access_token", access, "enroll_token", r.str("enroll_token"), "credential", ak.create(r.body["options"], testOrigin), "origin", testOrigin, "name", "Again"), http.StatusBadRequest, "invalid_credential", "")

	// Without user verification: refused.
	noUV := newAuthenticator(t)
	noUV.noUV = true
	r = c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
	expectErr(t, c.post("/identity/factors/passkey/finish", "access_token", access, "enroll_token", r.str("enroll_token"), "credential", noUV.create(r.body["options"], testOrigin), "origin", testOrigin, "name", "NoUV"), http.StatusBadRequest, "invalid_credential", "")

	// As second factor: options with the password when the client sends rp_id and
	// origin.
	password := func() tresponse {
		return c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", testPassword, "rp_id", "example.org", "origin", testOrigin)
	}
	r = password()
	expectErr(t, r, http.StatusUnauthorized, "factor_required", "")
	// Without recovery codes, none is offered.
	if f, _ := r.body["factors"].([]any); len(f) != 1 || f[0] != "passkey" {
		t.Fatalf("factors %v", r.body)
	}
	if allow, _ := options(t, r.body["passkey_options"])["allowCredentials"].([]any); len(allow) != 1 {
		t.Fatalf("passkey options %v", r.body["passkey_options"])
	}
	factor := func(r tresponse, assertion, origin string) tresponse {
		return c.post("/identity/token", "grant_type", "factor", "factor_token", r.str("factor_token"), "method", "passkey", "assertion", assertion, "origin", origin)
	}
	ak.count = 1
	claims := tokenClaims(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, nil), testOrigin))
	if !slices.Equal(claims.AMR, []string{"pwd", "hwk"}) {
		t.Fatalf("amr %v", claims.AMR)
	}
	// A relying party the client doesn't allow, with the password: no passkey is
	// offered, and with only a passkey and no recovery codes nothing is left, which
	// the client tells the person.
	r = c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", testPassword, "rp_id", "other.org", "origin", testOrigin)
	expectErr(t, r, http.StatusUnauthorized, "factor_required", "")
	if f, ok := r.body["factors"].([]any); !ok || len(f) != 0 || r.body["passkey_options"] != nil {
		t.Fatalf("factors without a passkey: %v", r.body)
	}
	// And a wrong password with it is still just a wrong password.
	expectErr(t, c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", "wrong", "rp_id", "other.org", "origin", "https://other.example"), http.StatusBadRequest, "invalid_grant", "credentials")

	// A sign count that doesn't increase is refused.
	r = password()
	expectErr(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "factor")
	// The token survived, a higher count works.
	ak.count = 5
	tokenClaims(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, nil), testOrigin))
	// Signed with another key, for another origin, or sent with another origin.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ak.count = 6
	r = password()
	expectErr(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, otherKey), testOrigin), http.StatusBadRequest, "invalid_grant", "factor")
	expectErr(t, factor(r, ak.get(r.body["passkey_options"], "https://evil.example.org", nil), testOrigin), http.StatusBadRequest, "invalid_grant", "factor")
	expectErr(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, nil), "https://webmail.example.net:8443"), http.StatusBadRequest, "invalid_grant", "factor")
	// Without user verification.
	ak.noUV = true
	expectErr(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "factor")
	ak.noUV = false
	tokenClaims(t, factor(r, ak.get(r.body["passkey_options"], testOrigin, nil), testOrigin))
	// Without rp_id and origin with the password: no options, the passkey can't be
	// used.
	r = c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", testPassword)
	if r.body["passkey_options"] != nil {
		t.Fatalf("options without origin: %v", r.body)
	}
	ak.count = 7
	expectErr(t, factor(r, `{}`, testOrigin), http.StatusBadRequest, "invalid_grant", "factor")

	// A passkey alone, no password: the account is the passkey's.
	passkeyOptions := func() tresponse {
		resp := c.post("/identity/token", "grant_type", "passkey_options", "rp_id", "example.org", "origin", testOrigin)
		expectStatus(t, resp, http.StatusOK)
		if pk := options(t, resp.body["options"]); pk["allowCredentials"] != nil || pk["userVerification"] != "required" {
			t.Fatalf("discoverable options %v", pk)
		}
		return resp
	}
	passkey := func(r tresponse, assertion, origin string) tresponse {
		return c.post("/identity/token", "grant_type", "passkey", "passkey_token", r.str("passkey_token"), "assertion", assertion, "origin", origin, "user_agent", "Safari")
	}
	expectErr(t, c.post("/identity/token", "grant_type", "passkey_options", "rp_id", "other.org", "origin", testOrigin), http.StatusBadRequest, "invalid_request", "")
	r = passkeyOptions()
	ak.count = 8
	pr := passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin)
	claims = tokenClaims(t, pr)
	if !slices.Equal(claims.AMR, []string{"hwk"}) || claims.Subject != "alice" || pr.str("email") != "alice@example.org" || pr.str("account") != "alice" {
		t.Fatalf("passkey sign-in %v %#v", pr.body, claims)
	}
	// Token used once.
	ak.count = 9
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "credentials")
	// Unknown credential.
	r = passkeyOptions()
	stranger := newAuthenticator(t)
	stranger.handle = ak.handle
	expectErr(t, passkey(r, stranger.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "credentials")
	// Another user handle.
	r = passkeyOptions()
	saved := ak.handle
	ak.handle = []byte("someone else")
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "credentials")
	ak.handle = saved
	// Sign count again.
	r = passkeyOptions()
	ak.count = 8
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "credentials")
	// Another origin.
	r = passkeyOptions()
	ak.count = 10
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), "https://webmail.example.net:8443"), http.StatusBadRequest, "invalid_grant", "credentials")
	// Of another client.
	r = passkeyOptions()
	expectErr(t, c.postAs("other", otherSecret, "/identity/token", "grant_type", "passkey", "passkey_token", r.str("passkey_token"), "assertion", ak.get(r.body["options"], testOrigin, nil), "origin", testOrigin), http.StatusBadRequest, "invalid_grant", "credentials")

	// A disabled account is refused, after the passkey.
	conf := mox.Conf.Dynamic.Accounts["alice"]
	conf.LoginDisabled = "test"
	mox.Conf.Dynamic.Accounts["alice"] = conf
	r = passkeyOptions()
	ak.count = 11
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_grant", "disabled")
	conf.LoginDisabled = ""
	mox.Conf.Dynamic.Accounts["alice"] = conf

	// Listed with its last use.
	r = c.post("/identity/factors/list", "access_token", access)
	l := r.body["factors"].([]any)
	if len(l) != 1 || l[0].(map[string]any)["type"] != "passkey" || l[0].(map[string]any)["lastUsed"] == nil {
		t.Fatalf("list %v", r.body)
	}
	f, err := store.FactorByCredentialID(ctxbg, b64u(ak.credID))
	tcheck(t, err, "passkey")
	if f.SignCount != 8 || !slices.Equal(f.Transports, []string{"internal"}) {
		t.Fatalf("stored passkey %#v", f)
	}

	// An authenticator app added later comes with recovery codes, as the account has
	// none; a second one doesn't replace them.
	_, r = enrollTOTP(t, c, access, "Phone")
	if codes, _ := r.body["recovery_codes"].([]any); len(codes) != 10 {
		t.Fatalf("recovery codes with the first app: %v", r.body)
	}
	_, r = enrollTOTP(t, c, access, "Tablet")
	if r.body["recovery_codes"] != nil {
		t.Fatalf("recovery codes with the second app: %v", r.body)
	}
	if n, err := store.RecoveryCodesLeft(ctxbg, "alice"); err != nil || n != 10 {
		t.Fatalf("recovery codes left %d %v", n, err)
	}
}

func TestRequiredDomain(t *testing.T) {
	defer setup(t)()
	c := newTClient(t)
	setSecondFactor(t, "required")

	if err := store.PasswordLoginRefused("bob"); !errors.Is(err, store.ErrFactorRequired) {
		t.Fatalf("password login: %v", err)
	}
	// Only with the identity service.
	saved := mox.Conf.Static.Identity
	mox.Conf.Static.Identity = nil
	if err := store.PasswordLoginRefused("bob"); err != nil {
		t.Fatalf("without identity service: %v", err)
	}
	mox.Conf.Static.Identity = saved
	setSecondFactor(t, "optional")
	if err := store.PasswordLoginRefused("bob"); err != nil {
		t.Fatalf("optional: %v", err)
	}
	setSecondFactor(t, "required")

	// No factor yet: a setup token, for the factor endpoints only.
	r := c.post("/identity/token", "grant_type", "password", "username", "bob@example.org", "password", testPassword)
	claims := tokenClaims(t, r)
	if !claims.Setup || r.body["setup"] != true || !slices.Equal(claims.AMR, []string{"pwd"}) {
		t.Fatalf("setup token %v %#v", r.body, claims)
	}
	access, refresh := r.str("access_token"), r.str("refresh_token")
	if _, _, err := OpenAccount(ctxbg, log, "bob@example.org", access); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("setup token on mail: %v", err)
	}
	expectErr(t, c.post("/identity/app-passwords/list", "access_token", access), http.StatusForbidden, "setup_required", "")
	expectErr(t, c.post("/identity/app-passwords/create", "access_token", access, "name", "Phone", "scope", "mail"), http.StatusForbidden, "setup_required", "")
	expectStatus(t, c.post("/identity/factors/list", "access_token", access), http.StatusOK)
	// Refreshing keeps it a setup token.
	r = c.post("/identity/token", "grant_type", "refresh_token", "refresh_token", refresh)
	if claims = tokenClaims(t, r); !claims.Setup {
		t.Fatalf("refreshed token not setup")
	}
	refresh = r.str("refresh_token")

	// The first factor makes the session count as signed in with it.
	_, _ = enrollTOTP(t, c, access, "Phone")
	r = c.post("/identity/token", "grant_type", "refresh_token", "refresh_token", refresh)
	claims = tokenClaims(t, r)
	if claims.Setup || r.body["setup"] != nil || !slices.Equal(claims.AMR, []string{"pwd", "otp"}) {
		t.Fatalf("after setup %v %#v", r.body, claims)
	}
	access = r.str("access_token")
	acc, _, err := OpenAccount(ctxbg, log, "bob@example.org", access)
	tcheck(t, err, "token on mail after setup")
	tcheck(t, acc.Close(), "close")
	r = c.post("/identity/app-passwords/create", "access_token", access, "name", "Phone", "scope", "mail")
	expectStatus(t, r, http.StatusCreated)
	expectAlert(t, "bob", "New app password")

	// A token of a password-only sign-in can't make app passwords.
	_, pwdAccess, _, err := NewSession(ctxbg, "webmail", "bob", "bob@example.org", "", "")
	tcheck(t, err, "session")
	expectErr(t, c.post("/identity/app-passwords/create", "access_token", pwdAccess, "name", "Laptop", "scope", "mail"), http.StatusForbidden, "factor_required", "")
	expectStatus(t, c.post("/identity/app-passwords/list", "access_token", pwdAccess), http.StatusOK)

	// The last factor can't be removed while required.
	r = c.post("/identity/factors/list", "access_token", access)
	l := r.body["factors"].([]any)
	id := int64(l[0].(map[string]any)["id"].(float64))
	expectErr(t, c.post("/identity/factors/remove", "access_token", access, "id", itoa(id)), http.StatusConflict, "last_factor", "")
	enrollTOTP(t, c, access, "Tablet")
	expectStatus(t, c.post("/identity/factors/remove", "access_token", access, "id", itoa(id)), http.StatusNoContent)

	// Import only while there is no factor.
	expectErr(t, c.post("/identity/factors/import", "access_token", access, "totp_secret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), http.StatusConflict, "exists", "")

	// Admin reset: factors and recovery codes gone, sessions ended, app passwords
	// removed, the person told.
	tcheck(t, store.FactorsReset(ctxbg, log, "bob"), "reset")
	if have, err := store.HasFactor(ctxbg, "bob"); err != nil || have {
		t.Fatalf("factors after reset: %v %v", have, err)
	}
	if n, err := store.RecoveryCodesLeft(ctxbg, "bob"); err != nil || n != 0 {
		t.Fatalf("recovery codes after reset: %d %v", n, err)
	}
	if l, err := store.AppPasswords(ctxbg, "bob"); err != nil || len(l) != 0 {
		t.Fatalf("app passwords after reset: %v %v", l, err)
	}
	if _, _, err := OpenAccount(ctxbg, log, "bob@example.org", access); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token after reset: %v", err)
	}
	expectAlert(t, "bob", "Your second factors were reset")

	// Now import works, once: the webmail's own authenticator app and recovery codes.
	r = c.post("/identity/token", "grant_type", "password", "username", "bob@example.org", "password", testPassword)
	access = r.str("access_token")
	secret := []byte("12345678901234567890")
	hashes := store.RecoveryCodeHash("ABCDEFGHIJKLMNOP") + "," + strings.ToUpper(store.RecoveryCodeHash("QRSTUVWXYZ234567"))
	expectErr(t, c.post("/identity/factors/import", "access_token", access, "totp_secret", "not base32!"), http.StatusBadRequest, "invalid_request", "")
	expectErr(t, c.post("/identity/factors/import", "access_token", access, "totp_secret", totpBase32.EncodeToString(secret), "recovery_hashes", "abcd"), http.StatusBadRequest, "invalid_request", "")
	r = c.post("/identity/factors/import", "access_token", access, "totp_secret", totpBase32.EncodeToString(secret), "recovery_hashes", hashes)
	expectStatus(t, r, http.StatusCreated)
	if r.str("type") != "totp" || r.str("name") != "Authenticator app" {
		t.Fatalf("import %v", r.body)
	}
	expectErr(t, c.post("/identity/factors/import", "access_token", access, "totp_secret", totpBase32.EncodeToString(secret)), http.StatusConflict, "exists", "")
	// The imported secret and codes work.
	r = c.post("/identity/token", "grant_type", "password", "username", "bob@example.org", "password", testPassword)
	r = c.post("/identity/token", "grant_type", "factor", "factor_token", r.str("factor_token"), "method", "totp", "code", totpCode(secret, TimeNow().Unix()/30))
	tokenClaims(t, r)
	r = c.post("/identity/token", "grant_type", "password", "username", "bob@example.org", "password", testPassword)
	r = c.post("/identity/token", "grant_type", "factor", "factor_token", r.str("factor_token"), "method", "recovery", "code", "qrstuvwxyz234567")
	tokenClaims(t, r)

	// Password change alert.
	acc, err = store.OpenAccount(log, "bob", false)
	tcheck(t, err, "open")
	tcheck(t, acc.SetPassword(log, "newpassword"), "set password")
	tcheck(t, acc.Close(), "close")
	expectAlert(t, "bob", "Your password was changed")

}

// The signed-in person proves holding a factor now, with a code or a passkey,
// for an app's re-verification before a sensitive change.
func TestFactorVerify(t *testing.T) {
	defer setup(t)()
	setOrigins(testOrigin)
	c := newTClient(t)
	t0 := time.Now().Truncate(30 * time.Second)
	TimeNow = func() time.Time { return t0 }
	step := t0.Unix() / 30

	_, access, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "session")
	verify := func(kv ...string) tresponse {
		return c.post("/identity/factors/verify", append([]string{"access_token", access}, kv...)...)
	}
	begin := func() tresponse {
		r := c.post("/identity/factors/verify/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
		expectStatus(t, r, http.StatusOK)
		return r
	}

	// Without a factor, a code is just wrong, and there is no passkey to ask for.
	expectErr(t, verify("code", "123456"), http.StatusBadRequest, "invalid_code", "")
	expectErr(t, c.post("/identity/factors/verify/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin), http.StatusConflict, "no_passkey", "")
	// A setup token is allowed, its account has no factor yet.
	setSecondFactor(t, "required")
	_, setupAccess, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "setup session")
	if claims, err := verifyToken(setupAccess); err != nil || !claims.Setup {
		t.Fatalf("not a setup token: %v %#v", err, claims)
	}
	expectErr(t, c.post("/identity/factors/verify", "access_token", setupAccess, "code", "123456"), http.StatusBadRequest, "invalid_code", "")
	setSecondFactor(t, "")

	// Bad requests: nothing, or a code and a passkey both, or no access token.
	expectErr(t, verify(), http.StatusBadRequest, "invalid_request", "")
	expectErr(t, verify("code", "123456", "verify_token", "x", "assertion", "{}", "origin", testOrigin), http.StatusBadRequest, "invalid_request", "")
	expectErr(t, verify("verify_token", "x", "assertion", "{}"), http.StatusBadRequest, "invalid_request", "")
	expectErr(t, c.post("/identity/factors/verify", "code", "123456"), http.StatusUnauthorized, "invalid_token", "")

	// Authenticator app: the enrollment's step can't be used again, the next step
	// can, once.
	secret, r := enrollTOTP(t, c, access, "Phone")
	codes, _ := r.body["recovery_codes"].([]any)
	expectErr(t, verify("code", totpCode(secret, step)), http.StatusBadRequest, "invalid_code", "")
	expectErr(t, verify("code", totpCode(secret, step+3)), http.StatusBadRequest, "invalid_code", "")
	expectStatus(t, verify("code", totpCode(secret, step+1)), http.StatusNoContent)
	expectErr(t, verify("code", totpCode(secret, step+1)), http.StatusBadRequest, "invalid_code", "")
	// Its last use is updated.
	r = c.post("/identity/factors/list", "access_token", access)
	if l, _ := r.body["factors"].([]any); len(l) != 1 || l[0].(map[string]any)["lastUsed"] == nil {
		t.Fatalf("list %v", r.body)
	}

	// A recovery code is used up.
	if len(codes) != 10 {
		t.Fatalf("recovery codes %v", codes)
	}
	code := codes[0].(string)
	expectStatus(t, verify("code", strings.ToLower(code)), http.StatusNoContent)
	expectErr(t, verify("code", code), http.StatusBadRequest, "invalid_code", "")
	if n, err := store.RecoveryCodesLeft(ctxbg, "alice"); err != nil || n != 9 {
		t.Fatalf("recovery codes left %d %v", n, err)
	}

	// Passkey.
	mox.LimitersInit()
	ak := newAuthenticator(t)
	r = c.post("/identity/factors/passkey/begin", "access_token", access, "rp_id", "example.org", "origin", testOrigin)
	expectStatus(t, c.post("/identity/factors/passkey/finish", "access_token", access, "enroll_token", r.str("enroll_token"), "credential", ak.create(r.body["options"], testOrigin), "origin", testOrigin, "name", "Laptop"), http.StatusCreated)
	expectErr(t, c.post("/identity/factors/verify/begin", "access_token", access, "rp_id", "other.org", "origin", testOrigin), http.StatusBadRequest, "invalid_request", "")
	passkey := func(r tresponse, assertion, origin string) tresponse {
		return verify("verify_token", r.str("verify_token"), "assertion", assertion, "origin", origin)
	}
	r = begin()
	if allow, _ := options(t, r.body["options"])["allowCredentials"].([]any); len(allow) != 1 {
		t.Fatalf("verify options %v", r.body["options"])
	}
	ak.count = 1
	expectStatus(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusNoContent)
	// Used once.
	ak.count = 2
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	// A sign count that doesn't increase, another key, another origin, sent with
	// another origin, no user verification: wrong, the token survives.
	r = begin()
	ak.count = 1
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	ak.count = 3
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, otherKey), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	expectErr(t, passkey(r, ak.get(r.body["options"], "https://evil.example.org", nil), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	ak.noUV = true
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	ak.noUV = false
	expectStatus(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusNoContent)

	// The fifth wrong try ends the token.
	mox.LimitersInit()
	r = begin()
	ak.count = 4
	for range 5 {
		expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, otherKey), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	}
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_credential", "")

	// Expired after 5 minutes.
	r = begin()
	TimeNow = func() time.Time { return t0.Add(5*time.Minute + time.Second) }
	expectErr(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusBadRequest, "invalid_credential", "")
	TimeNow = func() time.Time { return t0 }

	// Bound to its account and its client.
	r = begin()
	_, bobAccess, _, err := NewSession(ctxbg, "webmail", "bob", "bob@example.org", "", "")
	tcheck(t, err, "bob session")
	expectErr(t, c.post("/identity/factors/verify", "access_token", bobAccess, "verify_token", r.str("verify_token"), "assertion", ak.get(r.body["options"], testOrigin, nil), "origin", testOrigin), http.StatusBadRequest, "invalid_credential", "")
	_, otherAccess, _, err := NewSession(ctxbg, "other", "alice", "alice@example.org", "", "")
	tcheck(t, err, "other session")
	expectErr(t, c.postAs("other", otherSecret, "/identity/factors/verify", "access_token", otherAccess, "verify_token", r.str("verify_token"), "assertion", ak.get(r.body["options"], testOrigin, nil), "origin", testOrigin), http.StatusBadRequest, "invalid_credential", "")
	// Still good for its own account and client.
	expectStatus(t, passkey(r, ak.get(r.body["options"], testOrigin, nil), testOrigin), http.StatusNoContent)
	f, err := store.FactorByCredentialID(ctxbg, b64u(ak.credID))
	tcheck(t, err, "passkey")
	if f.SignCount != 4 || f.LastUsed.IsZero() {
		t.Fatalf("stored passkey %#v", f)
	}

	// Wrong codes count in the visitor's limits like wrong sign-ins, and are
	// recorded.
	mox.LimitersInit()
	var limited bool
	for i := 0; i < 30 && !limited; i++ {
		limited = verify("code", totpCode(secret, step+5)).status == http.StatusTooManyRequests
	}
	if !limited {
		t.Fatalf("wrong codes never hit the limit")
	}
	for i := 0; ; i++ {
		las, err := store.LoginAttemptList(ctxbg, "alice", 0)
		tcheck(t, err, "login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Protocol == "identity" && la.AuthMech == "passkey" && la.Result == store.AuthBadFactor
		}) && slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.Protocol == "identity" && la.AuthMech == "recovery" && la.Result == store.AuthSuccess
		}) {
			break
		} else if i == 100 {
			t.Fatalf("verification attempts not recorded: %v", las)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestFactorChangeAuthKey checks that a person's token, which the webmail has too,
// can't change their factors once there is an auth key: it could take away what
// protects the person's other sign-ins.
func TestFactorChangeAuthKey(t *testing.T) {
	defer setup(t)()
	c := newTClient(t)
	access := c.post("/identity/token", "grant_type", "password", "username", "alice@example.org", "password", testPassword).str("access_token")
	_, r := enrollTOTP(t, c, access, "Phone") // Without an auth key, as before.
	id := itoa(int64(r.body["id"].(float64)))

	key, err := store.AuthKeyCreate(ctxbg)
	tcheck(t, err, "auth key")
	webmailKey, err := store.WebmailKeyCreate(ctxbg)
	tcheck(t, err, "webmail key")
	for _, op := range []string{"totp/begin", "totp/finish", "passkey/begin", "passkey/finish", "email/begin", "email/finish", "remove", "recovery", "import"} {
		for _, k := range []string{"", webmailKey, store.AuthKeyPrefix + "wrong"} {
			expectErr(t, c.post("/identity/factors/"+op, "access_token", access, "id", id, "auth_key", k), http.StatusForbidden, "auth_key_required", "")
		}
	}
	expectStatus(t, c.post("/identity/factors/list", "access_token", access), http.StatusOK)
	expectErr(t, c.post("/identity/factors/verify", "access_token", access, "code", "000000"), http.StatusBadRequest, "invalid_code", "")
	expectStatus(t, c.post("/identity/factors/remove", "access_token", access, "id", id, "auth_key", key), http.StatusNoContent)
}
