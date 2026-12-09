package identity

import (
	"context"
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
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"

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

// Handler returns the handler for the token, revoke, keys and app password
// endpoints, below Path. With forwarded, the peer's address is taken from
// X-Forwarded-For, like for the admin pages.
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
	case "app-passwords/list", "app-passwords/create", "app-passwords/remove":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "405 - method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.appPasswords(log, w, r, strings.TrimPrefix(r.URL.Path, Path+"app-passwords/"))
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
}

// parseForm reads the url-encoded body, of limited size. Fields in the URL are
// not used: secrets don't belong there.
func parseForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	return r.ParseForm() == nil
}

func (h handler) token(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	peer := webauth.RemoteIP(log, h.forwarded, r)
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

func (h handler) passwordGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, peer net.IP) {
	username := norm.NFC.String(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	userAgent := r.PostForm.Get("user_agent")
	remoteIP, proxied, ok := visitor(r, peer)
	if username == "" || password == "" || utf8.RuneCountInString(userAgent) > 200 || !ok {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}

	now := time.Now()
	canAdd, add := mox.LimiterFailedAuth.CanAdd, mox.LimiterFailedAuth.Add
	if proxied {
		canAdd, add = mox.LimiterFailedAuth.CanAddProxied, mox.LimiterFailedAuth.AddProxied
	}
	if !canAdd(remoteIP, now, 1) {
		metrics.AuthenticationRatelimitedInc("identity")
		log.Debug("refusing identity sign-in due to many auth failures", slog.Any("remoteip", remoteIP))
		writeTooMany(log, w)
		return
	}

	var localIP string
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		localIP, _, _ = net.SplitHostPort(a.String())
	}
	la := store.LoginAttempt{
		LoginAddress: username,
		RemoteIP:     remoteIP.String(),
		LocalIP:      localIP,
		TLS:          store.LoginAttemptTLS(r.TLS),
		Protocol:     "identity",
		UserAgent:    userAgent,
		AuthMech:     "password",
		Result:       store.AuthError, // Replaced below.
	}
	defer func() {
		store.LoginAttemptAdd(context.Background(), log, la)
		if la.Result == store.AuthSuccess {
			mox.LimiterFailedAuth.Reset(remoteIP, now)
		} else {
			add(remoteIP, now, 1)
		}
	}()

	acc, accName, err := store.OpenEmailAuth(log, username, password, true)
	la.AccountName = accName
	if err != nil {
		if errors.Is(err, store.ErrUnknownCredentials) {
			la.Result = store.AuthBadCredentials
			log.Info("identity sign-in failed", slog.String("username", username), slog.Any("remote", remoteIP))
			writeError(log, w, http.StatusBadRequest, "invalid_grant", "credentials")
			return
		} else if errors.Is(err, store.ErrLoginDisabled) {
			la.Result = store.LoginRefusedResult(err)
			log.Info("identity sign-in refused", slog.String("username", username), slog.Any("err", err))
			writeError(log, w, http.StatusBadRequest, "invalid_grant", grantReason(err))
			return
		}
		log.Errorx("checking credentials for identity sign-in", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	accName = acc.Name
	err = acc.Close()
	log.Check(err, "closing account")

	s, access, refresh, err := NewSession(r.Context(), clientID, accName, username, remoteIP.String(), userAgent)
	if err != nil {
		log.Errorx("starting identity session", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	la.AccountName = accName
	la.Result = store.AuthSuccess
	log.Info("identity sign-in", slog.String("account", accName), slog.String("client", clientID), slog.String("sid", s.SessionID))
	writeJSON(log, w, http.StatusOK, tokenResponse{access, "Bearer", int(AccessTokenLifetime / time.Second), refresh, s.SessionID, accName, username})
}

// NewSession starts a session of a client for an account, after its password was
// checked, and returns it with its first access and refresh tokens.
func NewSession(ctx context.Context, clientID, accountName, email, remoteIP, userAgent string) (s store.IdentitySession, access, refresh string, rerr error) {
	s, refresh, err := store.IdentitySessionAdd(ctx, clientID, accountName, email, remoteIP, userAgent)
	if err != nil {
		return s, "", "", err
	}
	access, err = newAccessToken(accountName, email, s.SessionID, clientID)
	if err != nil {
		return s, "", "", err
	}
	return s, access, refresh, nil
}

func (h handler) refreshGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, peer net.IP) {
	token := r.PostForm.Get("refresh_token")
	remoteIP, _, ok := visitor(r, peer)
	if token == "" || !ok {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	s, refresh, err := store.IdentitySessionRefresh(r.Context(), log, clientID, token, remoteIP.String(), func(s store.IdentitySession) error {
		conf, ok := mox.Conf.Account(s.AccountName)
		if !ok {
			return store.ErrIdentitySessionUnknown
		}
		return store.LoginRefused(conf)
	})
	if err != nil {
		if errors.Is(err, store.ErrIdentitySessionUnknown) || errors.Is(err, store.ErrIdentityRefreshReused) || errors.Is(err, store.ErrLoginDisabled) {
			writeError(log, w, http.StatusBadRequest, "invalid_grant", grantReason(err))
			return
		}
		log.Errorx("refreshing identity session", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	access, err := newAccessToken(s.AccountName, s.LoginAddress, s.SessionID, clientID)
	if err != nil {
		log.Errorx("making access token", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(log, w, http.StatusOK, tokenResponse{access, "Bearer", int(AccessTokenLifetime / time.Second), refresh, s.SessionID, s.AccountName, s.LoginAddress})
}

func (h handler) revoke(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	peer := webauth.RemoteIP(log, h.forwarded, r)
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
