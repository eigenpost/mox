package identity

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

const verifyTokenLifetime = 5 * time.Minute

type verifyBeginJSON struct {
	VerifyToken string                        `json:"verify_token"`
	Options     *protocol.CredentialAssertion `json:"options"`
}

// verifyBegin starts a passkey check of the signed-in person: the options for the
// browser, limited to the account's passkeys, and a verify_token for verify.
func (h handler) verifyBegin(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, t Token) {
	wa, rpID, origin, err := relyingParty(clientID, r.PostForm.Get("rp_id"), r.PostForm.Get("origin"))
	if err != nil {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	user, err := accountPasskeyUser(r.Context(), t.Subject, t.Email)
	if err != nil {
		log.Errorx("listing passkeys", err, slog.String("account", t.Subject))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if len(user.WebAuthnCredentials()) == 0 {
		writeError(log, w, http.StatusConflict, "no_passkey", "")
		return
	}
	opts, session, err := wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		log.Errorx("starting passkey verification", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	token, err := pendingAdd(&pending{
		kind:     "verify",
		clientID: clientID,
		account:  t.Subject,
		expires:  TimeNow().Add(verifyTokenLifetime),
		email:    t.Email,
		webauthn: session,
		rpID:     rpID,
		origin:   origin,
	})
	if err != nil {
		log.Errorx("making verify token", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(log, w, http.StatusOK, verifyBeginJSON{token, opts})
}

// isTOTPCode returns whether code has the form of an authenticator app code, six
// digits. Recovery codes are longer.
func isTOTPCode(code string) bool {
	code = strings.TrimSpace(code)
	return len(code) == totpDigits && strings.Trim(code, "0123456789") == ""
}

// verify checks that the signed-in person holds a factor now, with a code of an
// authenticator app, a recovery code (used up) or a passkey assertion started by
// verifyBegin. Apps ask for it before a sensitive change. Wrong answers count in
// the visitor's limits like wrong sign-ins. Tokens for setting up a factor are
// allowed: their account has no factor, so a code is just wrong.
func (h handler) verify(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string, t Token) {
	code := r.PostForm.Get("code")
	token, assertion, origin := r.PostForm.Get("verify_token"), r.PostForm.Get("assertion"), r.PostForm.Get("origin")
	var method, wrongError string
	switch {
	case code != "" && token == "" && assertion == "" && r.PostForm.Get("method") == "email":
		method, wrongError = "email", "invalid_code"
	case code != "" && token == "" && assertion == "":
		method, wrongError = "recovery", "invalid_code"
		if isTOTPCode(code) {
			method = "totp"
		}
	case code == "" && token != "" && assertion != "" && origin != "":
		method, wrongError = "passkey", "invalid_credential"
	default:
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}

	peer := webauth.RemoteIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	a, ok := beginAttempt(log, w, r, peer, method, "")
	if !ok {
		return
	}
	defer a.finish(log)
	a.la.LoginAddress = t.Email
	a.la.AccountName = t.Subject

	var err error
	p := &pending{account: t.Subject, email: t.Email, codeKey: "verify:" + t.Subject}
	if method == "passkey" {
		var ok bool
		p, ok = pendingTake(token, "verify", clientID, t.Subject)
		if !ok {
			a.la.Result = store.AuthBadFactor
			writeError(log, w, http.StatusBadRequest, wrongError, "")
			return
		}
	}
	err = checkFactor(r.Context(), clientID, p, method, code, assertion, origin)
	if errors.Is(err, errWrongFactor) {
		if method == "passkey" {
			pendingRestore(token, p)
		}
		a.la.Result = store.AuthBadFactor
		log.Infox("identity factor verification failed", err, slog.String("account", t.Subject), slog.String("method", method))
		writeError(log, w, http.StatusBadRequest, wrongError, "")
		return
	} else if err != nil {
		if method == "passkey" {
			pendingRestore(token, p)
		}
		log.Errorx("verifying second factor", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	a.la.Result = store.AuthSuccess
	log.Info("identity factor verified", slog.String("account", t.Subject), slog.String("method", method))
	w.WriteHeader(http.StatusNoContent)
}
