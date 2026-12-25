package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

// ClientSecretPrefix starts every client secret, so a secret is never taken for
// a password, send key or refresh token.
const ClientSecretPrefix = "epcs_"

// Path is where the endpoints are served, on the listeners with the admin pages.
const Path = "/identity/"

// Handler returns the handler for the token, revoke, keys, app password,
// scheduled message and system mail endpoints, below Path. With forwarded, the peer's address is
// taken from X-Forwarded-For, like for the admin pages.
func Handler(forwarded bool) http.Handler {
	return handler{forwarded}
}

type handler struct {
	forwarded bool
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := pkglog.WithContext(r.Context())
	w.Header().Set("Cache-Control", "no-store")
	if !Enabled() {
		http.NotFound(w, r)
		return
	}

	switch strings.TrimPrefix(r.URL.Path, Path) {
	case "token":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.token(log, w, r)
	case "revoke":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.revoke(log, w, r)
	case "factors/list", "factors/totp/begin", "factors/totp/finish", "factors/passkey/begin", "factors/passkey/finish", "factors/remove", "factors/recovery", "factors/import", "factors/verify/begin", "factors/verify", "factors/email/begin", "factors/email/finish", "factors/verify/email":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.factors(log, w, r, strings.TrimPrefix(r.URL.Path, Path+"factors/"))
	case "reset/check":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.resetCheck(log, w, r)
	case "app-passwords/list", "app-passwords/create", "app-passwords/profile", "app-passwords/remove":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.appPasswords(log, w, r, strings.TrimPrefix(r.URL.Path, Path+"app-passwords/"))
	case "scheduled/list", "scheduled/cancel", "scheduled/release":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.scheduled(log, w, r, strings.TrimPrefix(r.URL.Path, Path+"scheduled/"))
	case "system-mail", "system-mail/looks", "system-mail/languages":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, Path) {
		case "system-mail":
			h.systemMail(log, w, r)
		case "system-mail/looks":
			h.mailLooks(log, w, r)
		default:
			h.mailLanguages(log, w, r)
		}
	case "keys":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		keysHandle(w)
	default:
		http.NotFound(w, r)
	}
}

type errorResponse struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

func writeJSON(log mlog.Log, w http.ResponseWriter, status int, v any) {
	buf, err := json.Marshal(v)
	if err != nil {
		log.Errorx("encoding identity response", err)
		http.Error(w, "500 - internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, err = w.Write(buf)
	log.Check(err, "writing identity response")
}

func writeError(log mlog.Log, w http.ResponseWriter, status int, code, reason string) {
	writeJSON(log, w, status, errorResponse{code, reason})
}

func writeTooMany(log mlog.Log, w http.ResponseWriter) {
	// Failed attempts are counted per minute and per day. Trying again after a minute
	// may still be too early, and then the answer says so again.
	w.Header().Set("Retry-After", "60")
	writeError(log, w, http.StatusTooManyRequests, "too_many_attempts", "")
}

// Successful client secrets, as SHA-256, by client id and secret hash, so the
// bcrypt check doesn't run for every token refresh.
var secretCache = struct {
	sync.Mutex
	m map[string][32]byte
}{m: map[string][32]byte{}}

// clientAuth checks the app's HTTP basic authentication, and writes an error
// response if it fails. Failures count in the limits of peer, the app's own
// address.
func (h handler) clientAuth(log mlog.Log, w http.ResponseWriter, r *http.Request, peer net.IP) (clientID string, ok bool) {
	now := time.Now()
	if !mox.LimiterFailedAuth.CanAdd(peer, now, 1) {
		metrics.AuthenticationRatelimitedInc("identity")
		writeTooMany(log, w)
		return "", false
	}
	fail := func() (string, bool) {
		mox.LimiterFailedAuth.Add(peer, now, 1)
		w.Header().Set("WWW-Authenticate", `Basic realm="identity"`)
		writeError(log, w, http.StatusUnauthorized, "invalid_client", "")
		return "", false
	}

	id, secret, ok := r.BasicAuth()
	if !ok || !strings.HasPrefix(secret, ClientSecretPrefix) {
		return fail()
	}
	client, ok := mox.Conf.Static.Identity.Clients[id]
	if !ok {
		log.Info("unknown identity client", slog.String("client", id), slog.Any("peer", peer))
		return fail()
	}
	key := id + "\x00" + client.SecretHash
	sum := sha256.Sum256([]byte(secret))
	secretCache.Lock()
	cached, have := secretCache.m[key]
	secretCache.Unlock()
	if !have || subtle.ConstantTimeCompare(cached[:], sum[:]) != 1 {
		if err := bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(secret)); err != nil {
			log.Info("bad identity client secret", slog.String("client", id), slog.Any("peer", peer))
			return fail()
		}
		secretCache.Lock()
		secretCache.m[key] = sum
		secretCache.Unlock()
	}
	return id, true
}

// visitor returns the address of the person the app makes the request for: the
// client_ip field if the peer is a trusted proxy, otherwise the peer. Proxied is
// set for an address from client_ip, which is never exempt from limits.
func visitor(r *http.Request, peer net.IP) (ip net.IP, proxied, ok bool) {
	s := r.PostForm.Get("client_ip")
	if s == "" || !mox.TrustedProxy(peer) {
		return peer, false, true
	}
	ip = net.ParseIP(s)
	if ip == nil {
		return nil, false, false
	}
	return ip, true, true
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	SessionID    string `json:"session_id"`
	Account      string `json:"account"`
	Email        string `json:"email"`
	Setup        bool   `json:"setup,omitempty"` // Only for setting up a second factor.
}

// parseForm reads the url-encoded body, of limited size. Fields in the URL are
// not used: secrets don't belong there.
func parseForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	return r.ParseForm() == nil
}

func (h handler) token(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	peer := webauth.ClientIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	clientID, ok := h.clientAuth(log, w, r, peer)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "password":
		h.passwordGrant(log, w, r, clientID, peer)
	case "refresh_token":
		h.refreshGrant(log, w, r, clientID, peer)
	case "factor":
		h.factorGrant(log, w, r, clientID, peer)
	case "factor_email":
		h.factorEmailGrant(log, w, r, clientID)
	case "passkey_options":
		h.passkeyOptionsGrant(log, w, r, clientID)
	case "passkey":
		h.passkeyGrant(log, w, r, clientID, peer)
	case "":
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
	default:
		writeError(log, w, http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

// grantReason returns the reason for an invalid_grant error.
func grantReason(err error) string {
	switch {
	case errors.Is(err, store.ErrSystemAccount):
		return "system"
	case errors.Is(err, store.ErrLoginDisabled):
		return "disabled"
	case errors.Is(err, store.ErrIdentityRefreshReused):
		return "reused"
	}
	return "credentials"
}

func (h handler) revoke(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	peer := webauth.ClientIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	clientID, ok := h.clientAuth(log, w, r, peer)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	sid := r.PostForm.Get("session_id")
	if sid == "" {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err := store.IdentitySessionEnd(r.Context(), log, clientID, sid); err != nil {
		log.Errorx("ending identity session", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

func keysHandle(w http.ResponseWriter) {
	l := jwks{Keys: []jwk{}}
	for _, k := range validKeys() {
		l.Keys = append(l.Keys, jwk{"OKP", "Ed25519", b64.EncodeToString(k.public), k.kid, "sig", "EdDSA"})
	}
	w.Header().Set("Cache-Control", "max-age=300")
	writeJSON(pkglog, w, http.StatusOK, l)
}
