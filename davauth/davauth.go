// Package davauth signs in clients of mox's DAV protocols, CalDAV and CardDAV,
// the same way: an access token of the identity service (HTTP Bearer), an app
// password of scope calendar or both, or the account's password, with the
// failed sign-in limiter and login attempts recorded under the protocol's name.
package davauth

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

// Server serves a DAV protocol below Path, which ends with a slash, to signed-in
// clients. With Forwarded, X-Forwarded-* headers give the client's address for
// rate limiting failed sign-ins. Without, X-Forwarded-For is only believed from
// a trusted proxy, see config.Static.TrustedProxies.
type Server struct {
	Protocol  string // "caldav" or "carddav": the basic realm, metrics, logging and login attempts.
	Path      string
	Forwarded bool

	// Handler returns the protocol's handler for a signed-in account, whose
	// principal is Path, the escaped account name and a slash. The account is
	// closed after the request.
	Handler func(log mlog.Log, acc *store.Account, principal string) http.Handler
}

// WellKnownHandler redirects /.well-known/caldav or /.well-known/carddav (RFC
// 6764) to the root at path, where clients find their principal after signing
// in.
func WellKnownHandler(path string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 308 keeps the method: clients send PROPFIND here, which a 301 may turn into a GET.
		http.Redirect(w, r, path, http.StatusPermanentRedirect)
	})
}

func (s Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := mlog.New(s.Protocol, nil).WithContext(ctx)

	email, password, ok := r.BasicAuth()
	// Apps signed in through the identity service send an access token instead.
	var token string
	if !ok && identity.Enabled() {
		if scheme, t, found := strings.Cut(r.Header.Get("Authorization"), " "); found && strings.EqualFold(scheme, "Bearer") && t != "" {
			token, ok = strings.TrimSpace(t), true
		}
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="`+s.Protocol+`"`)
		http.Error(w, "401 - unauthorized - use http basic auth with email address as username", http.StatusUnauthorized)
		return
	}
	if token == "" {
		log = log.With(slog.String("username", email))
	}

	t0 := time.Now()
	remoteIP := webauth.RemoteIP(log, s.Forwarded, r)
	if remoteIP == nil {
		log.Debug("cannot find remote ip for rate limiter")
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	// A trusted proxy, such as a webmail, tells us which client it makes the request
	// for. Without the header, the request is the proxy's own.
	var proxied bool
	if !s.Forwarded && mox.TrustedProxy(remoteIP) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ip := net.ParseIP(strings.TrimSpace(strings.Split(xff, ",")[0]))
			if ip == nil {
				log.Debug("bad x-forwarded-for from trusted proxy", slog.String("xforwardedfor", xff))
				http.Error(w, "400 - bad request - bad x-forwarded-for header", http.StatusBadRequest)
				return
			}
			remoteIP, proxied = ip, true
		}
	}
	// A client address passed on by a proxy is never exempt from limits.
	canAdd, add := mox.LimiterFailedAuth.CanAdd, mox.LimiterFailedAuth.Add
	if proxied {
		canAdd, add = mox.LimiterFailedAuth.CanAddProxied, mox.LimiterFailedAuth.AddProxied
	}
	if !canAdd(remoteIP, t0, 1) {
		metrics.AuthenticationRatelimitedInc(s.Protocol)
		log.Debug("refusing connection due to many auth failures", slog.Any("remoteip", remoteIP))
		http.Error(w, "429 - too many auth attempts", http.StatusTooManyRequests)
		return
	}

	la := loginAttempt(r, s.Protocol)
	la.LoginAddress = email
	if proxied {
		la.RemoteIP = remoteIP.String()
	}
	defer func() {
		store.LoginAttemptAdd(context.Background(), log, la)
	}()

	if token != "" {
		la.AuthMech = "bearer"
		acc, tok, err := identity.OpenAccount(ctx, log, "", token)
		la.LoginAddress = tok.Email
		la.AccountName = tok.Subject
		if tok.ClientName != "" {
			la.UserAgent = tok.ClientName
		}
		if err == nil {
			conf, _ := acc.Conf()
			if err = store.LoginRefused(conf); err != nil {
				la.Result = store.LoginRefusedResult(err)
				xerr := acc.Close()
				log.Check(xerr, "closing account")
			}
		} else if errors.Is(err, identity.ErrInvalidToken) {
			la.Result = store.AuthBadCredentials
		}
		if err != nil {
			add(remoteIP, t0, 1)
			if la.Result != store.AuthError {
				log.Infox(s.Protocol+" sign-in with token refused", err)
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				http.Error(w, "401 - unauthorized - invalid token", http.StatusUnauthorized)
				return
			}
			log.Errorx("verifying token", err)
			http.Error(w, "500 - internal server error - verifying token", http.StatusInternalServerError)
			return
		}
		s.serveAccount(w, r, log, acc, &la, remoteIP, t0)
		return
	}

	var acc *store.Account
	var accName string
	var err error
	if store.IsAppPassword(password) {
		la.AuthMech = "basic"
		var ap store.AppPasswordInfo
		acc, accName, ap, err = store.OpenEmailAppPassword(ctx, log, email, password, store.AppPasswordCalendar, remoteIP.String())
		if err == nil {
			la.UserAgent = ap.Name
			conf, _ := acc.Conf()
			if err = store.LoginRefused(conf); err != nil {
				xerr := acc.Close()
				log.Check(xerr, "closing account")
			}
		}
	} else {
		acc, accName, err = store.OpenEmailAuth(log, email, password, true)
		if err == nil {
			// Apps then ask for another password: an app password works.
			if err = store.PasswordLoginRefused(acc.Name); err != nil {
				xerr := acc.Close()
				log.Check(xerr, "closing account")
			}
		}
	}
	la.AccountName = accName
	if err != nil {
		add(remoteIP, t0, 1)
		if errors.Is(err, mox.ErrDomainNotFound) || errors.Is(err, mox.ErrAddressNotFound) || errors.Is(err, store.ErrUnknownCredentials) || errors.Is(err, store.ErrLoginDisabled) || errors.Is(err, store.ErrFactorRequired) {
			la.Result = store.AuthBadCredentials
			msg := "use http basic auth with email address as username"
			if errors.Is(err, store.ErrLoginDisabled) {
				la.Result = store.LoginRefusedResult(err)
				msg = "login is disabled for this account"
			} else if errors.Is(err, store.ErrFactorRequired) {
				la.Result = store.AuthFactorRequired
				msg = "second factor required, use an app password"
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="`+s.Protocol+`"`)
			http.Error(w, "401 - unauthorized - "+msg, http.StatusUnauthorized)
			return
		}
		log.Errorx("verifying credentials", err)
		http.Error(w, "500 - internal server error - verifying credentials", http.StatusInternalServerError)
		return
	}
	s.serveAccount(w, r, log, acc, &la, remoteIP, t0)
}

// serveAccount serves a request signed in to acc, and closes acc.
func (s Server) serveAccount(w http.ResponseWriter, r *http.Request, log mlog.Log, acc *store.Account, la *store.LoginAttempt, remoteIP net.IP, t0 time.Time) {
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	la.AccountName = acc.Name
	la.Result = store.AuthSuccess
	mox.LimiterFailedAuth.Reset(remoteIP, t0)

	principal := s.Path + url.PathEscape(acc.Name) + "/"

	// Only the root and the signed-in account's own resources exist for this
	// client.
	p := r.URL.Path
	if p != s.Path && p != strings.TrimSuffix(s.Path, "/") && !strings.HasPrefix(p, principal) && p != strings.TrimSuffix(principal, "/") {
		http.Error(w, "404 - not found", http.StatusNotFound)
		return
	}

	s.Handler(log, acc, principal).ServeHTTP(w, r)
}

func loginAttempt(r *http.Request, protocol string) store.LoginAttempt {
	remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if remoteIP == "" {
		remoteIP = r.RemoteAddr
	}
	return store.LoginAttempt{
		RemoteIP:  remoteIP,
		TLS:       store.LoginAttemptTLS(r.TLS),
		Protocol:  protocol,
		AuthMech:  "httpbasic",
		UserAgent: r.UserAgent(),
		Result:    store.AuthError, // Replaced by caller.
	}
}
