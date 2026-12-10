package identity

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

type emailBeginJSON struct {
	EnrollToken string `json:"enroll_token"`
}

// writeCodeSendError answers a code that couldn't be sent: the limit, with how
// long to wait, or a server error.
func writeCodeSendError(log mlog.Log, w http.ResponseWriter, err error) {
	if retry, ok := emailCodeRetry(err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
		writeError(log, w, http.StatusTooManyRequests, "too_many_codes", "")
		return
	}
	log.Errorx("sending email code", err)
	writeError(log, w, http.StatusInternalServerError, "server_error", "")
}

// factorEmailGrant mails the code of a sign-in waiting for its factor to the
// account's email factor. The factor_token stays valid: the person then uses
// the factor grant with method email.
func (h handler) factorEmailGrant(log mlog.Log, w http.ResponseWriter, r *http.Request, clientID string) {
	p, ok := pendingGet(r.PostForm.Get("factor_token"), "factor", clientID, "")
	if !ok {
		writeError(log, w, http.StatusBadRequest, "invalid_grant", "credentials")
		return
	}
	f, ok, err := emailFactor(r.Context(), p.account)
	if err != nil {
		log.Errorx("looking up email factor", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	} else if !ok {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err := emailCodeSend(r.Context(), log, p.account, p.email, p.codeKey, f.Address); err != nil {
		writeCodeSendError(log, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// resetCheck lets a client that is resetting a forgotten password check the
// person's second factor first. The reset link went to the recovery address,
// which is also where email codes go, so only an authenticator code or a
// recovery code counts here: one inbox must never give both the password and the
// factor. An account whose only factors can't be checked this way (an email code,
// or a passkey without recovery codes left) is reset by an administrator.
func (h handler) resetCheck(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	peer := webauth.RemoteIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	if _, ok := h.clientAuth(log, w, r, peer); !ok {
		return
	}
	if !parseForm(w, r) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	address, err := smtp.ParseAddress(norm.NFC.String(strings.TrimSpace(r.PostForm.Get("address"))))
	if err != nil {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	ctx := r.Context()

	accName, _, _, _, err := mox.LookupAddress(address.Localpart, address.Domain, false, false, false)
	if err != nil {
		writeError(log, w, http.StatusNotFound, "not_found", "")
		return
	}
	factors, err := store.Factors(ctx, accName)
	if err != nil {
		log.Errorx("listing factors", err, slog.String("account", accName))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if len(factors) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var haveTOTP bool
	for _, f := range factors {
		if f.Type == store.FactorTOTP {
			haveTOTP = true
		}
	}
	codesLeft, err := store.RecoveryCodesLeft(ctx, accName)
	if err != nil {
		log.Errorx("counting recovery codes", err, slog.String("account", accName))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if !haveTOTP && codesLeft == 0 {
		writeError(log, w, http.StatusConflict, "needs_administrator", "")
		return
	}
	if code == "" {
		writeError(log, w, http.StatusConflict, "code_required", "")
		return
	}

	method := "recovery"
	if isTOTPCode(code) {
		method = "totp"
	}
	a, ok := beginAttempt(log, w, r, peer, "reset-"+method, "")
	if !ok {
		return
	}
	defer a.finish(log)
	a.la.LoginAddress = address.String()
	a.la.AccountName = accName

	err = checkFactor(ctx, "", &pending{account: accName, email: address.String()}, method, code, "", "")
	if errors.Is(err, errWrongFactor) {
		a.la.Result = store.AuthBadFactor
		log.Infox("identity reset factor check failed", err, slog.String("account", accName), slog.String("method", method))
		writeError(log, w, http.StatusBadRequest, "invalid_code", "")
		return
	} else if err != nil {
		log.Errorx("checking factor for reset", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	a.la.Result = store.AuthSuccess
	log.Info("identity reset factor checked", slog.String("account", accName), slog.String("method", method))
	w.WriteHeader(http.StatusNoContent)
}
