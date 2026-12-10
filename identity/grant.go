package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/text/unicode/norm"

	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

// attempt is a sign-in attempt at the token endpoint: it is recorded in the login
// history, and counts in the limits of the visitor's address unless it succeeds.
type attempt struct {
	la       store.LoginAttempt
	remoteIP net.IP
	now      time.Time
	add      func(ip net.IP, tm time.Time, n int64) bool
}

// beginAttempt checks the visitor's limits and starts a login attempt. It writes
// the error response if it can't continue.
func beginAttempt(log mlog.Log, w http.ResponseWriter, r *http.Request, peer net.IP, mech, userAgent string) (*attempt, bool) {
	remoteIP, proxied, ok := visitor(r, peer)
	if !ok || utf8.RuneCountInString(userAgent) > 200 {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return nil, false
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
		return nil, false
	}
	var localIP string
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		localIP, _, _ = net.SplitHostPort(a.String())
	}
	a := &attempt{
		la: store.LoginAttempt{
			RemoteIP:  remoteIP.String(),
			LocalIP:   localIP,
			TLS:       store.LoginAttemptTLS(r.TLS),
			Protocol:  "identity",
			UserAgent: userAgent,
			AuthMech:  mech,
			Result:    store.AuthError, // Replaced later.
		},
		remoteIP: remoteIP,
		now:      now,
		add:      add,
	}
	return a, true
}

// finish records the attempt. A success resets the visitor's failures; a correct
// password that needs a factor neither counts nor resets.
func (a *attempt) finish(log mlog.Log) {
	store.LoginAttemptAdd(context.Background(), log, a.la)
	switch a.la.Result {
	case store.AuthSuccess:
		mox.LimiterFailedAuth.Reset(a.remoteIP, a.now)
	case store.AuthFactorAsked:
	default:
		a.add(a.remoteIP, a.now, 1)
	}
}

type factorRequiredResponse struct {
	Error          string                        `json:"error"`
	FactorToken    string                        `json:"factor_token"`
	Factors        []string                      `json:"factors"`
	EmailHint      *string                       `json:"email_hint"`
	PasskeyOptions *protocol.CredentialAssertion `json:"passkey_options"`
}

func (h handler) passwordGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, peer net.IP) {
	username := norm.NFC.String(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	userAgent := r.PostForm.Get("user_agent")
	rpID, origin := r.PostForm.Get("rp_id"), r.PostForm.Get("origin")
	if username == "" || password == "" {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	// For passkey options, should the account have a passkey. An origin the client
	// doesn't list only means no passkey is offered: the password is still checked,
	// and an account with another factor still signs in with it.
	var wa *webauthn.WebAuthn
	if rpID != "" || origin != "" {
		var err error
		wa, rpID, origin, err = relyingParty(clientID, rpID, origin)
		if err != nil {
			log.Debugx("no passkey for this sign-in", err, slog.String("client", clientID), slog.String("origin", origin))
			wa = nil
		}
	}

	a, ok := beginAttempt(log, w, r, peer, "password", userAgent)
	if !ok {
		return
	}
	a.la.LoginAddress = username
	defer a.finish(log)

	acc, accName, err := store.OpenEmailAuth(log, username, password, true)
	a.la.AccountName = accName
	if err != nil {
		if errors.Is(err, store.ErrUnknownCredentials) {
			a.la.Result = store.AuthBadCredentials
			log.Info("identity sign-in failed", slog.String("username", username), slog.Any("remote", a.remoteIP))
			writeError(log, w, http.StatusBadRequest, "invalid_grant", "credentials")
			return
		} else if errors.Is(err, store.ErrLoginDisabled) {
			a.la.Result = store.LoginRefusedResult(err)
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
	a.la.AccountName = accName

	factors, err := store.Factors(r.Context(), accName)
	if err != nil {
		log.Errorx("listing factors", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if len(factors) > 0 {
		h.factorRequired(log, w, r, a, clientID, accName, username, userAgent, factors, wa, rpID, origin)
		return
	}

	h.signedIn(log, w, r, a, clientID, accName, username, []string{"pwd"})
}

// factorRequired answers a correct password for an account with factors: the
// client continues with the factor grant, using the factor_token.
func (h handler) factorRequired(log mlog.Log, w http.ResponseWriter, r *http.Request, a *attempt, clientID, accName, email, userAgent string, factors []store.Factor, wa *webauthn.WebAuthn, rpID, origin string) {
	p := &pending{
		kind:      "factor",
		clientID:  clientID,
		account:   accName,
		expires:   TimeNow().Add(factorTokenLifetime),
		email:     email,
		userAgent: userAgent,
		rpID:      rpID,
		origin:    origin,
	}
	var haveTOTP, havePasskey bool
	var emailHint string
	for _, f := range factors {
		switch f.Type {
		case store.FactorTOTP:
			haveTOTP = true
		case store.FactorPasskey:
			havePasskey = true
		case store.FactorEmail:
			emailHint = maskAddress(f.Address)
		}
	}
	resp := factorRequiredResponse{Error: "factor_required", Factors: []string{}}
	if haveTOTP {
		resp.Factors = append(resp.Factors, "totp")
	}
	// A passkey is offered only where it can be used: with the client's relying party.
	if havePasskey && wa != nil {
		resp.Factors = append(resp.Factors, "passkey")
		user, err := accountPasskeyUser(r.Context(), accName, email)
		if err == nil {
			var opts *protocol.CredentialAssertion
			opts, p.webauthn, err = wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
			resp.PasskeyOptions = opts
		}
		if err != nil {
			log.Errorx("starting passkey assertion", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
	}
	if emailHint != "" {
		resp.Factors = append(resp.Factors, "email")
		resp.EmailHint = &emailHint
	}
	if n, err := store.RecoveryCodesLeft(r.Context(), accName); err != nil {
		log.Errorx("counting recovery codes", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	} else if n > 0 {
		resp.Factors = append(resp.Factors, "recovery")
	}
	// The code mailed for this sign-in works only for it.
	key, err := randomToken()
	if err != nil {
		log.Errorx("making code key", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	p.codeKey = "factor:" + key
	token, err := pendingAdd(p)
	if err != nil {
		log.Errorx("making factor token", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	resp.FactorToken = token
	a.la.Result = store.AuthFactorAsked
	log.Info("identity sign-in needs second factor", slog.String("account", accName), slog.String("client", clientID))
	writeJSON(log, w, http.StatusUnauthorized, resp)
}

// signedIn starts a session after a complete sign-in, tells the person about a
// new device, and answers with the tokens.
func (h handler) signedIn(log mlog.Log, w http.ResponseWriter, r *http.Request, a *attempt, clientID, accName, email string, amr []string) {
	s, access, refresh, setup, err := startSession(r.Context(), clientID, accName, email, a.la.RemoteIP, a.la.UserAgent, amr)
	if err != nil {
		log.Errorx("starting identity session", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	a.la.AccountName = accName
	a.la.LoginAddress = email
	a.la.Result = store.AuthSuccess
	log.Info("identity sign-in", slog.String("account", accName), slog.String("client", clientID), slog.String("sid", s.SessionID), slog.Any("amr", amr))

	if isNew, err := store.IdentityDeviceSeen(r.Context(), accName, a.la.UserAgent, a.la.RemoteIP); err != nil {
		log.Errorx("recording device", err)
	} else if isNew {
		store.Alert(log, accName, store.AlertMessage{
			Subject: "New sign-in to your account",
			What:    fmt.Sprintf("Your account was signed in to from a device not seen in the last 90 days, through %s.", clientDisplayName(clientID)),
			Address: a.la.RemoteIP,
			Device:  a.la.UserAgent,
		})
	}

	writeJSON(log, w, http.StatusOK, tokenResponse{access, "Bearer", int(AccessTokenLifetime / time.Second), refresh, s.SessionID, accName, email, setup})
}

func clientDisplayName(clientID string) string {
	if name, ok := clientName(clientID); ok {
		return name
	}
	return clientID
}

// setupRequired returns whether an account must set up a second factor before
// its tokens work for anything else.
func setupRequired(ctx context.Context, accountName string) (bool, error) {
	if !mox.Conf.SecondFactorRequired(accountName) {
		return false, nil
	}
	have, err := store.HasFactor(ctx, accountName)
	return !have, err
}

func startSession(ctx context.Context, clientID, accountName, email, remoteIP, userAgent string, amr []string) (s store.IdentitySession, access, refresh string, setup bool, rerr error) {
	setup, err := setupRequired(ctx, accountName)
	if err != nil {
		return s, "", "", false, err
	}
	s, refresh, err = store.IdentitySessionAddAMR(ctx, clientID, accountName, email, remoteIP, userAgent, amr)
	if err != nil {
		return s, "", "", false, err
	}
	access, err = newAccessTokenAMR(accountName, email, s.SessionID, clientID, amr, setup)
	if err != nil {
		return s, "", "", false, err
	}
	return s, access, refresh, setup, nil
}

// NewSession starts a session of a client for an account, after its password was
// checked, and returns it with its first access and refresh tokens.
func NewSession(ctx context.Context, clientID, accountName, email, remoteIP, userAgent string) (s store.IdentitySession, access, refresh string, rerr error) {
	s, access, refresh, _, rerr = startSession(ctx, clientID, accountName, email, remoteIP, userAgent, []string{"pwd"})
	return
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
	// Whether the account still has to set up a factor can change during a session:
	// it did, or its domain started requiring one.
	setup, err := setupRequired(r.Context(), s.AccountName)
	if err != nil {
		log.Errorx("checking factors", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	access, err := newAccessTokenAMR(s.AccountName, s.LoginAddress, s.SessionID, clientID, s.Methods(), setup)
	if err != nil {
		log.Errorx("making access token", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(log, w, http.StatusOK, tokenResponse{access, "Bearer", int(AccessTokenLifetime / time.Second), refresh, s.SessionID, s.AccountName, s.LoginAddress, setup})
}

// factorGrant completes a password sign-in with a second factor: an authenticator
// app code, a recovery code or a passkey assertion.
func (h handler) factorGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, peer net.IP) {
	token := r.PostForm.Get("factor_token")
	method := r.PostForm.Get("method")
	code := r.PostForm.Get("code")
	assertion := r.PostForm.Get("assertion")
	origin := r.PostForm.Get("origin")
	var amr string
	switch method {
	case "totp":
		amr = "otp"
	case "recovery":
		amr = "rec"
	case "passkey":
		amr = "hwk"
	case "email":
		amr = "email"
	}
	if token == "" || amr == "" || method == "passkey" && assertion == "" || method != "passkey" && code == "" {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}

	a, ok := beginAttempt(log, w, r, peer, method, "")
	if !ok {
		return
	}
	defer a.finish(log)

	p, ok := pendingTake(token, "factor", clientID, "")
	if !ok {
		a.la.Result = store.AuthBadCredentials
		writeError(log, w, http.StatusBadRequest, "invalid_grant", "credentials")
		return
	}
	a.la.LoginAddress = p.email
	a.la.AccountName = p.account
	a.la.UserAgent = p.userAgent

	// The account may have been disabled since the password.
	if conf, ok := mox.Conf.Account(p.account); !ok {
		a.la.Result = store.AuthBadCredentials
		writeError(log, w, http.StatusBadRequest, "invalid_grant", "credentials")
		return
	} else if err := store.LoginRefused(conf); err != nil {
		a.la.Result = store.LoginRefusedResult(err)
		writeError(log, w, http.StatusBadRequest, "invalid_grant", grantReason(err))
		return
	}

	err := checkFactor(r.Context(), clientID, p, method, code, assertion, origin)
	if errors.Is(err, errWrongFactor) {
		pendingRestore(token, p)
		a.la.Result = store.AuthBadFactor
		log.Infox("identity second factor failed", err, slog.String("account", p.account), slog.String("method", method))
		writeError(log, w, http.StatusBadRequest, "invalid_grant", "factor")
		return
	} else if err != nil {
		pendingRestore(token, p)
		log.Errorx("checking second factor", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	h.signedIn(log, w, r, a, clientID, p.account, p.email, []string{"pwd", amr})
}

var errWrongFactor = errors.New("wrong code or assertion")

// checkFactor checks the code or assertion of a factor sign-in. Every failure
// that the person could have caused returns errWrongFactor.
func checkFactor(ctx context.Context, clientID string, p *pending, method, code, assertion, origin string) error {
	switch method {
	case "totp":
		return checkTOTP(ctx, p.account, code)

	case "recovery":
		err := store.RecoveryCodeUse(ctx, p.account, code)
		if errors.Is(err, store.ErrRecoveryCode) {
			return fmt.Errorf("%w: %v", errWrongFactor, err)
		}
		return err

	case "email":
		f, ok, err := emailFactor(ctx, p.account)
		if err != nil {
			return err
		} else if !ok || p.codeKey == "" || !emailCodeCheck(p.codeKey, code) {
			return fmt.Errorf("%w: wrong or no email code", errWrongFactor)
		}
		if err := store.FactorUsed(ctx, f.ID); err != nil && !errors.Is(err, store.ErrFactorUnknown) {
			return err
		}
		return nil

	case "passkey":
		if p.webauthn == nil || origin == "" {
			return fmt.Errorf("%w: no passkey ceremony for this sign-in", errWrongFactor)
		}
		wa, _, o, err := relyingParty(clientID, p.rpID, origin)
		if err != nil || o != p.origin {
			return fmt.Errorf("%w: other origin", errWrongFactor)
		}
		parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(assertion))
		if err != nil {
			return fmt.Errorf("%w: parsing assertion: %v", errWrongFactor, err)
		}
		user, err := accountPasskeyUser(ctx, p.account, p.email)
		if err != nil {
			return err
		}
		c, err := wa.ValidateLogin(user, *p.webauthn, parsed)
		if err != nil {
			return fmt.Errorf("%w: %v", errWrongFactor, err)
		}
		f, ok := user.passkeyFactor(c)
		if !ok {
			return fmt.Errorf("%w: unknown credential", errWrongFactor)
		}
		if err := passkeyUsed(ctx, f, c); errors.Is(err, store.ErrFactorReplay) || errors.Is(err, store.ErrFactorUnknown) {
			return fmt.Errorf("%w: %v", errWrongFactor, err)
		} else if err != nil {
			return err
		}
		return nil
	}
	return fmt.Errorf("%w: unknown method", errWrongFactor)
}

// checkTOTP checks a code against the authenticator apps of an account, and
// records the step it matched so the code can't be used again.
func checkTOTP(ctx context.Context, accountName, code string) error {
	factors, err := store.Factors(ctx, accountName)
	if err != nil {
		return err
	}
	now := TimeNow()
	for _, f := range factors {
		if f.Type != store.FactorTOTP {
			continue
		}
		secret, err := openSecret(accountName, f.TOTPSealed)
		if err != nil {
			return fmt.Errorf("opening authenticator app secret: %v", err)
		}
		step, ok := totpMatch(secret, code, now)
		if !ok {
			continue
		}
		err = store.FactorTOTPUse(ctx, f.ID, step)
		if errors.Is(err, store.ErrFactorReplay) || errors.Is(err, store.ErrFactorUnknown) {
			return fmt.Errorf("%w: %v", errWrongFactor, err)
		}
		return err
	}
	return fmt.Errorf("%w: no matching authenticator app", errWrongFactor)
}

type passkeyOptionsResponse struct {
	Options      *protocol.CredentialAssertion `json:"options"`
	PasskeyToken string                        `json:"passkey_token"`
}

// passkeyOptionsGrant starts a sign-in with a passkey alone: the options for the
// browser, without naming an account, and a passkey_token for the passkey grant.
func (h handler) passkeyOptionsGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string) {
	wa, rpID, origin, err := relyingParty(clientID, r.PostForm.Get("rp_id"), r.PostForm.Get("origin"))
	if err != nil {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	opts, session, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		log.Errorx("starting passkey sign-in", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	token, err := pendingAdd(&pending{
		kind:     "passkey",
		clientID: clientID,
		expires:  TimeNow().Add(passkeyTokenLifetime),
		webauthn: session,
		rpID:     rpID,
		origin:   origin,
	})
	if err != nil {
		log.Errorx("making passkey token", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(log, w, http.StatusOK, passkeyOptionsResponse{opts, token})
}

// passkeyGrant signs in with a passkey alone, no password: the account is the
// passkey's.
func (h handler) passkeyGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, peer net.IP) {
	token := r.PostForm.Get("passkey_token")
	assertion := r.PostForm.Get("assertion")
	origin := r.PostForm.Get("origin")
	if token == "" || assertion == "" || origin == "" {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	a, ok := beginAttempt(log, w, r, peer, "passkey", r.PostForm.Get("user_agent"))
	if !ok {
		return
	}
	defer a.finish(log)

	fail := func(err error) {
		a.la.Result = store.AuthBadCredentials
		log.Infox("identity passkey sign-in failed", err, slog.Any("remote", a.remoteIP))
		writeError(log, w, http.StatusBadRequest, "invalid_grant", "credentials")
	}

	p, ok := pendingTake(token, "passkey", clientID, "")
	if !ok {
		fail(errors.New("unknown passkey token"))
		return
	}
	wa, _, o, err := relyingParty(clientID, p.rpID, origin)
	if err != nil || o != p.origin {
		fail(errors.New("other origin"))
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(assertion))
	if err != nil {
		fail(fmt.Errorf("parsing assertion: %v", err))
		return
	}

	var user passkeyUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		f, err := store.FactorByCredentialID(r.Context(), b64.EncodeToString(rawID))
		if err != nil {
			return nil, err
		}
		conf, ok := mox.Conf.Account(f.AccountName)
		if !ok {
			return nil, errors.New("unknown account")
		}
		user, err = accountPasskeyUser(r.Context(), f.AccountName, store.AccountAddress(conf))
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(userHandle, user.handle) {
			return nil, errors.New("user handle of other account")
		}
		return user, nil
	}
	_, c, err := wa.ValidatePasskeyLogin(handler, *p.webauthn, parsed)
	if err != nil {
		fail(err)
		return
	}
	a.la.AccountName = user.account
	a.la.LoginAddress = user.name

	conf, ok := mox.Conf.Account(user.account)
	if !ok {
		fail(errors.New("unknown account"))
		return
	} else if err := store.LoginRefused(conf); err != nil {
		a.la.Result = store.LoginRefusedResult(err)
		writeError(log, w, http.StatusBadRequest, "invalid_grant", grantReason(err))
		return
	}
	f, ok := user.passkeyFactor(c)
	if !ok {
		fail(errors.New("unknown credential"))
		return
	}
	if err := passkeyUsed(r.Context(), f, c); errors.Is(err, store.ErrFactorReplay) || errors.Is(err, store.ErrFactorUnknown) {
		fail(err)
		return
	} else if err != nil {
		log.Errorx("recording passkey use", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if user.name == "" {
		fail(errors.New("account without address"))
		return
	}
	h.signedIn(log, w, r, a, clientID, user.account, user.name, []string{"hwk"})
}
