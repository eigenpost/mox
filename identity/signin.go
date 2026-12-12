package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/store"
)

// OAuthBearerError is the RFC 7628 error a server sends as challenge when an
// OAUTHBEARER sign-in fails. The client answers with a single 0x01 byte, then
// the server sends its usual failure.
const OAuthBearerError = `{"status":"invalid_token"}`

// Token is a checked access token, for a sign-in on a mail protocol.
type Token struct {
	Claims
	ClientName string // For the login attempt's user agent.
}

// OpenAccount checks an access token presented with address at sign-in and opens
// the token's account. Address must be an address of that account. If address
// is empty, the address of the token is used. The token is checked locally: its
// signature, expiry, audience and issuer, and that its session and client still
// exist.
//
// The caller must check store.LoginRefused like after a password. For a bad
// token, a token for setting up a second factor, or an address of another
// account, ErrInvalidToken is returned.
func OpenAccount(ctx context.Context, log mlog.Log, address, token string) (racc *store.Account, rt Token, rerr error) {
	t, err := checkToken(ctx, token)
	if err != nil {
		return nil, t, err
	}
	c := t.Claims
	if c.Setup {
		// Only for setting up a second factor.
		return nil, t, fmt.Errorf("%w: setup token", ErrInvalidToken)
	}

	if address == "" {
		address = c.Email
	}
	acc, _, _, err := store.OpenEmail(log, address, false)
	if errors.Is(err, store.ErrUnknownCredentials) {
		return nil, t, fmt.Errorf("%w: unknown address", ErrInvalidToken)
	} else if err != nil {
		return nil, t, err
	}
	if acc.Name != c.Subject {
		err := acc.Close()
		log.Check(err, "closing account")
		return nil, t, fmt.Errorf("%w: address of another account", ErrInvalidToken)
	}
	return acc, t, nil
}

// checkToken checks an access token locally: its signature, expiry, audience and
// issuer, and that its session and client still exist. For a bad token,
// ErrInvalidToken is returned, with the token's claims if they could be read.
func checkToken(ctx context.Context, token string) (Token, error) {
	if !Enabled() {
		return Token{}, fmt.Errorf("%w: identity service not configured", ErrInvalidToken)
	}
	c, err := verifyToken(token)
	if err != nil {
		return Token{}, err
	}
	name, ok := clientName(c.ClientID)
	if !ok {
		return Token{}, fmt.Errorf("%w: unknown client", ErrInvalidToken)
	}
	t := Token{c, name}
	if store.IdentitySessionEnded(c.SessionID) {
		return t, fmt.Errorf("%w: session ended", ErrInvalidToken)
	}
	s, err := store.IdentitySessionGet(ctx, c.SessionID)
	if errors.Is(err, store.ErrIdentitySessionUnknown) {
		return t, fmt.Errorf("%w: unknown or ended session", ErrInvalidToken)
	} else if err != nil {
		return t, err
	} else if s.ClientID != c.ClientID || s.AccountName != c.Subject {
		return t, fmt.Errorf("%w: session does not match token", ErrInvalidToken)
	}
	return t, nil
}

// ParseXOAUTH2 parses the initial response of SASL XOAUTH2:
// "user=" address 0x01 "auth=Bearer " token 0x01 0x01.
func ParseXOAUTH2(buf []byte) (address, token string, err error) {
	s := string(buf)
	if !strings.HasSuffix(s, "\x01\x01") {
		return "", "", errors.New("xoauth2: missing final 0x01 0x01")
	}
	t := strings.Split(strings.TrimSuffix(s, "\x01\x01"), "\x01")
	for _, kv := range t {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return "", "", errors.New("xoauth2: field without =")
		}
		switch k {
		case "user":
			address = v
		case "auth":
			token, ok = bearer(v)
			if !ok {
				return "", "", errors.New("xoauth2: auth is not a bearer token")
			}
		}
	}
	if address == "" || token == "" {
		return "", "", errors.New("xoauth2: missing user or auth")
	}
	return address, token, nil
}

// ParseOAuthBearer parses the initial response of SASL OAUTHBEARER (RFC 7628):
// a GS2 header with the optional authorization identity, e.g. "n,a=address,",
// then 0x01-separated key=value pairs ending in 0x01 0x01. Address is empty when
// the client left it out.
func ParseOAuthBearer(buf []byte) (address, token string, err error) {
	s := string(buf)
	// GS2 header: channel binding flag, authzid, and an empty field. Channel binding
	// is not supported by OAUTHBEARER.
	flag, rest, ok := strings.Cut(s, ",")
	if !ok || flag != "n" && flag != "y" {
		return "", "", errors.New("oauthbearer: bad gs2 header")
	}
	authz, rest, ok := strings.Cut(rest, ",")
	if !ok {
		return "", "", errors.New("oauthbearer: bad gs2 header")
	}
	if authz != "" {
		a, ok := strings.CutPrefix(authz, "a=")
		if !ok {
			return "", "", errors.New("oauthbearer: bad authorization identity")
		}
		// Escaped as in RFC 5801 saslname.
		var sb strings.Builder
		for i := 0; i < len(a); i++ {
			if a[i] != '=' {
				sb.WriteByte(a[i])
			} else if strings.HasPrefix(a[i:], "=2C") {
				sb.WriteByte(',')
				i += 2
			} else if strings.HasPrefix(a[i:], "=3D") {
				sb.WriteByte('=')
				i += 2
			} else {
				return "", "", errors.New("oauthbearer: bad escape in authorization identity")
			}
		}
		address = sb.String()
	}
	if !strings.HasPrefix(rest, "\x01") || !strings.HasSuffix(rest, "\x01\x01") || len(rest) < 3 {
		return "", "", errors.New("oauthbearer: bad key/value list")
	}
	for _, kv := range strings.Split(rest[1:len(rest)-2], "\x01") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return "", "", errors.New("oauthbearer: field without =")
		}
		if k == "auth" {
			token, ok = bearer(v)
			if !ok {
				return "", "", errors.New("oauthbearer: auth is not a bearer token")
			}
		}
	}
	if token == "" {
		return "", "", errors.New("oauthbearer: missing auth")
	}
	return address, token, nil
}

// bearer returns the token of an "auth" value "Bearer <token>". The scheme is
// case-insensitive, like in HTTP.
func bearer(v string) (string, bool) {
	scheme, token, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

// SessionCheckInterval is how often a connection signed in with an access token
// checks whether its session has ended. Shortened by tests and by localserve's
// -shorttimers.
var SessionCheckInterval = time.Minute

// WatchSession calls ended once session sid has ended, checking every
// SessionCheckInterval, until stop is called. A connection signed in with a token
// uses it to close itself when the session ends, even though its token may still
// be valid for a while.
func WatchSession(log mlog.Log, sid string, ended func()) (stop func()) {
	stopc := make(chan struct{})
	var once sync.Once
	go func() {
		defer func() {
			x := recover()
			if x != nil {
				log.Error("unhandled panic in identity session watcher", slog.Any("err", x))
				debug.PrintStack()
				metrics.PanicInc(metrics.Store)
			}
		}()

		t := time.NewTicker(SessionCheckInterval)
		defer t.Stop()
		for {
			select {
			case <-stopc:
				return
			case <-t.C:
				if store.IdentitySessionEnded(sid) {
					log.Info("identity session ended, closing connection", slog.String("sid", sid))
					ended()
					return
				}
			}
		}
	}()
	return func() {
		once.Do(func() { close(stopc) })
	}
}
