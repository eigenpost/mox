package identity

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Short-lived state between two requests of a sign-in, a factor enrollment or a
// passkey check: the factor_token after a correct password, the passkey_token of
// a passkey sign-in, the enroll_token of a new factor, the verify_token of a
// passkey check of a signed-in person. It is kept in memory: it lives for
// minutes, is used once, and after a restart the person just starts again, so
// writing it to the database would only cost a write per sign-in.
type pending struct {
	kind     string // "factor", "passkey", "enroll" or "verify".
	clientID string
	account  string // Empty for "passkey": the credential names the account.
	expires  time.Time
	wrong    int // Wrong codes so far.

	// Of the password request, for the session made after the factor.
	email     string
	userAgent string

	// For passkeys: the ceremony, and where it runs.
	webauthn *webauthn.SessionData
	rpID     string
	origin   string

	// For "enroll": what is set up, and the authenticator app secret.
	factorType string
	secret     []byte

	// For an email code: what the code is bound to, and for "enroll" where it goes.
	codeKey string
	address string
}

const (
	factorTokenLifetime  = 5 * time.Minute
	passkeyTokenLifetime = 5 * time.Minute
	enrollTokenLifetime  = 10 * time.Minute

	// A factor_token, enroll_token or verify_token ends at this many wrong codes, after which the
	// person starts again (with the password for a sign-in). The visitor's limits on
	// failed sign-ins apply as well.
	maxWrongCodes = 5
)

var pendings = struct {
	sync.Mutex
	m map[string]*pending
}{m: map[string]*pending{}}

// pendingAdd stores p under a new random token, and returns the token.
func pendingAdd(p *pending) (string, error) {
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	now := TimeNow()
	pendings.Lock()
	defer pendings.Unlock()
	for k, v := range pendings.m {
		if now.After(v.expires) {
			delete(pendings.m, k)
		}
	}
	pendings.m[token] = p
	return token, nil
}

// pendingGet returns the state of a token of kind for clientID, and, when account
// is not empty, of that account, leaving it in place.
func pendingGet(token, kind, clientID, account string) (*pending, bool) {
	pendings.Lock()
	defer pendings.Unlock()
	p, ok := pendings.m[token]
	if !ok || p.kind != kind || p.clientID != clientID || account != "" && p.account != account {
		return nil, false
	}
	if TimeNow().After(p.expires) {
		delete(pendings.m, token)
		return nil, false
	}
	return p, true
}

// pendingTake returns and removes the state of a token, for a single use: only
// one request can take it.
func pendingTake(token, kind, clientID, account string) (*pending, bool) {
	p, ok := pendingGet(token, kind, clientID, account)
	if !ok {
		return nil, false
	}
	pendings.Lock()
	defer pendings.Unlock()
	if pendings.m[token] != p {
		return nil, false
	}
	delete(pendings.m, token)
	return p, true
}

// pendingRestore puts back the state of a token taken for checking a code that
// turned out wrong, counting the wrong code.
func pendingRestore(token string, p *pending) {
	pendings.Lock()
	defer pendings.Unlock()
	p.wrong++
	if p.wrong >= maxWrongCodes || TimeNow().After(p.expires) {
		return
	}
	pendings.m[token] = p
}

// randomToken returns 32 random bytes, base64url.
func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("reading random bytes: %v", err)
	}
	return b64.EncodeToString(buf), nil
}
