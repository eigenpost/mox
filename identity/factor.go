package identity

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// factorJSON is a factor as the factor endpoints answer it.
type factorJSON struct {
	ID       int64   `json:"id"`
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Created  string  `json:"created"`
	LastUsed *string `json:"lastUsed"`

	// Only from the first factor's finish.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

func factorToJSON(f store.FactorInfo) factorJSON {
	var lastUsed *string
	if f.LastUsed != nil {
		s := f.LastUsed.UTC().Format(time.RFC3339)
		lastUsed = &s
	}
	return factorJSON{ID: f.ID, Type: string(f.Type), Name: f.Name, Created: f.Created.UTC().Format(time.RFC3339), LastUsed: lastUsed}
}

type factorListJSON struct {
	Factors           []factorJSON `json:"factors"`
	RecoveryCodesLeft int          `json:"recoveryCodesLeft"`
}

type totpBeginJSON struct {
	EnrollToken string `json:"enroll_token"`
	Secret      string `json:"secret"`
	URI         string `json:"uri"`
}

type passkeyBeginJSON struct {
	EnrollToken string                       `json:"enroll_token"`
	Options     *protocol.CredentialCreation `json:"options"`
}

type recoveryJSON struct {
	Codes []string `json:"codes"`
}

const recoveryCodeCount = 10

// newRecoveryCodes returns ten recovery codes and their hashes. Each is 10
// random bytes as 16 base32 characters.
func newRecoveryCodes() (codes, hashes []string, rerr error) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for range recoveryCodeCount {
		buf := make([]byte, 10)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, fmt.Errorf("making recovery code: %v", err)
		}
		c := enc.EncodeToString(buf)
		codes = append(codes, c)
		hashes = append(hashes, store.RecoveryCodeHash(c))
	}
	return codes, hashes, nil
}

// totpIssuer is the name an authenticator app shows for the account: the domain
// of the address, which people know, else the mail server's host name.
func totpIssuer(email string) string {
	if a, err := smtp.ParseAddress(email); err == nil {
		return a.Domain.Name()
	}
	return mox.Conf.Static.HostnameDomain.Name()
}

// authorizedFactorChange returns whether factors can be changed with key: when it is
// the auth key, or there is none.
func authorizedFactorChange(ctx context.Context, key string) (bool, error) {
	if store.IsAuthKey(key) {
		if ok, err := store.ServiceKeyCheck(ctx, key); err != nil || ok {
			return ok, err
		}
	}
	exists, err := store.AuthKeyExists(ctx)
	return !exists, err
}

// factors serves the person's own second factors: op is list, totp/begin,
// totp/finish, passkey/begin, passkey/finish, remove, recovery, import,
// verify/begin or verify. Tokens
// for setting up a factor work here, they are made for it.
func (h handler) factors(log mlog.Log, w http.ResponseWriter, r *http.Request, op string) {
	clientID, t, ok := h.personToken(log, w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	accName := t.Subject

	// A token of the person's is also with the webmail, which must not be able to take
	// their factors away: with an auth key, changing them needs it.
	switch op {
	case "list", "verify/begin", "verify", "verify/email":
	default:
		if ok, err := authorizedFactorChange(ctx, r.PostForm.Get("auth_key")); err != nil {
			log.Errorx("checking auth key", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		} else if !ok {
			writeError(log, w, http.StatusForbidden, "auth_key_required", "")
			return
		}
	}

	serverError := func(err error, msg string) {
		log.Errorx(msg, err, slog.String("account", accName))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
	}
	alert := func(kind, name string) {
		store.Alert(log, accName, store.AlertMessage{
			Kind:    kind,
			Values:  map[string]string{"name": name},
			Address: requestAddress(log, h.forwarded, r),
			Device:  sessionDevice(ctx, t),
		})
	}
	// added stores a new factor and lets a session in which the first factor was set
	// up count as signed in with it. An authenticator app gives the account recovery
	// codes when it has none left; a passkey gives none: people don't expect codes
	// with a passkey, and can make them any time.
	added := func(f store.Factor, amr string) {
		var codes, hashes []string
		if f.Type == store.FactorTOTP {
			var err error
			codes, hashes, err = newRecoveryCodes()
			if err != nil {
				serverError(err, "making recovery codes")
				return
			}
		}
		f, first, codesAdded, err := store.FactorAdd(ctx, f, hashes)
		if errors.Is(err, store.ErrCredentialID) {
			writeError(log, w, http.StatusBadRequest, "invalid_credential", "")
			return
		} else if errors.Is(err, store.ErrEmailFactor) {
			writeError(log, w, http.StatusConflict, "exists", "")
			return
		} else if err != nil {
			serverError(err, "adding factor")
			return
		}
		resp := factorToJSON(f.Info())
		if codesAdded {
			resp.RecoveryCodes = codes
		}
		if first {
			if err := store.IdentitySessionAMRAdd(ctx, t.SessionID, amr); err != nil && !errors.Is(err, store.ErrIdentitySessionUnknown) {
				log.Errorx("adding sign-in method to session", err)
			}
		}
		log.Info("second factor added", slog.String("account", accName), slog.String("type", string(f.Type)), slog.Int64("id", f.ID))
		alert("factorAdded", f.Name)
		writeJSON(log, w, http.StatusCreated, resp)
	}

	switch op {
	case "list":
		l, err := store.FactorInfos(ctx, accName)
		if err != nil {
			serverError(err, "listing factors")
			return
		}
		n, err := store.RecoveryCodesLeft(ctx, accName)
		if err != nil {
			serverError(err, "counting recovery codes")
			return
		}
		resp := factorListJSON{Factors: []factorJSON{}, RecoveryCodesLeft: n}
		for _, f := range l {
			resp.Factors = append(resp.Factors, factorToJSON(f))
		}
		writeJSON(log, w, http.StatusOK, resp)

	case "totp/begin":
		secret := make([]byte, 20)
		if _, err := rand.Read(secret); err != nil {
			serverError(err, "making secret")
			return
		}
		token, err := pendingAdd(&pending{
			kind:       "enroll",
			clientID:   clientID,
			account:    accName,
			expires:    TimeNow().Add(enrollTokenLifetime),
			factorType: string(store.FactorTOTP),
			secret:     secret,
		})
		if err != nil {
			serverError(err, "making enroll token")
			return
		}
		writeJSON(log, w, http.StatusOK, totpBeginJSON{token, totpBase32.EncodeToString(secret), totpURI(totpIssuer(t.Email), t.Email, secret)})

	case "totp/finish":
		token, code, name := r.PostForm.Get("enroll_token"), r.PostForm.Get("code"), r.PostForm.Get("name")
		if store.CheckFactorName(name) != nil || code == "" {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		p, ok := pendingTake(token, "enroll", clientID, accName)
		if !ok || p.factorType != string(store.FactorTOTP) {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		step, ok := totpMatch(p.secret, code, TimeNow())
		if !ok {
			pendingRestore(token, p)
			writeError(log, w, http.StatusBadRequest, "invalid_code", "")
			return
		}
		sealed, err := sealSecret(accName, p.secret)
		if err != nil {
			serverError(err, "sealing secret")
			return
		}
		added(store.Factor{AccountName: accName, Type: store.FactorTOTP, Name: name, TOTPSealed: sealed, LastStep: step}, "otp")

	case "passkey/begin":
		wa, rpID, origin, err := relyingParty(clientID, r.PostForm.Get("rp_id"), r.PostForm.Get("origin"))
		if err != nil {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		user, err := accountPasskeyUser(ctx, accName, t.Email)
		if err != nil {
			serverError(err, "listing passkeys")
			return
		}
		var exclude []protocol.CredentialDescriptor
		for _, c := range user.WebAuthnCredentials() {
			exclude = append(exclude, c.Descriptor())
		}
		opts, session, err := wa.BeginRegistration(user, webauthn.WithExclusions(exclude))
		if err != nil {
			serverError(err, "starting passkey registration")
			return
		}
		token, err := pendingAdd(&pending{
			kind:       "enroll",
			clientID:   clientID,
			account:    accName,
			expires:    TimeNow().Add(enrollTokenLifetime),
			factorType: string(store.FactorPasskey),
			webauthn:   session,
			rpID:       rpID,
			origin:     origin,
			email:      t.Email,
		})
		if err != nil {
			serverError(err, "making enroll token")
			return
		}
		writeJSON(log, w, http.StatusOK, passkeyBeginJSON{token, opts})

	case "passkey/finish":
		token, cred, origin, name := r.PostForm.Get("enroll_token"), r.PostForm.Get("credential"), r.PostForm.Get("origin"), r.PostForm.Get("name")
		if store.CheckFactorName(name) != nil || cred == "" || origin == "" {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		p, ok := pendingTake(token, "enroll", clientID, accName)
		if !ok || p.factorType != string(store.FactorPasskey) {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		f, err := newPasskey(clientID, accName, p, cred, origin, name)
		if err != nil {
			log.Infox("passkey registration refused", err, slog.String("account", accName))
			writeError(log, w, http.StatusBadRequest, "invalid_credential", "")
			return
		}
		added(f, "hwk")

	case "remove":
		id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		f, err := store.FactorRemove(ctx, accName, id, mox.Conf.SecondFactorRequired(accName))
		if errors.Is(err, store.ErrFactorUnknown) {
			writeError(log, w, http.StatusNotFound, "not_found", "")
			return
		} else if errors.Is(err, store.ErrLastFactor) {
			writeError(log, w, http.StatusConflict, "last_factor", "")
			return
		} else if err != nil {
			serverError(err, "removing factor")
			return
		}
		log.Info("second factor removed", slog.String("account", accName), slog.Int64("id", id))
		alert("factorRemoved", f.Name)
		w.WriteHeader(http.StatusNoContent)

	case "recovery":
		codes, hashes, err := newRecoveryCodes()
		if err != nil {
			serverError(err, "making recovery codes")
			return
		}
		if err := store.RecoveryCodesReplace(ctx, accName, hashes); err != nil {
			serverError(err, "replacing recovery codes")
			return
		}
		log.Info("recovery codes replaced", slog.String("account", accName))
		writeJSON(log, w, http.StatusOK, recoveryJSON{codes})

	case "import":
		secret, err := parseTOTPSecret(r.PostForm.Get("totp_secret"))
		if err != nil {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		var hashes []string
		if s := strings.TrimSpace(r.PostForm.Get("recovery_hashes")); s != "" {
			for _, h := range strings.Split(s, ",") {
				h = strings.ToLower(strings.TrimSpace(h))
				if buf, err := hex.DecodeString(h); err != nil || len(buf) != 32 {
					writeError(log, w, http.StatusBadRequest, "invalid_request", "")
					return
				}
				hashes = append(hashes, h)
			}
		}
		if len(hashes) > 2*recoveryCodeCount {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		name := r.PostForm.Get("name")
		if name == "" {
			name = "Authenticator app"
		}
		if store.CheckFactorName(name) != nil {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		sealed, err := sealSecret(accName, secret)
		if err != nil {
			serverError(err, "sealing secret")
			return
		}
		f, err := store.FactorImport(ctx, store.Factor{AccountName: accName, Type: store.FactorTOTP, Name: name, TOTPSealed: sealed}, hashes)
		if errors.Is(err, store.ErrFactorExists) {
			writeError(log, w, http.StatusConflict, "exists", "")
			return
		} else if err != nil {
			serverError(err, "importing factor")
			return
		}
		log.Info("second factor imported", slog.String("account", accName), slog.Int64("id", f.ID), slog.Int("recoverycodes", len(hashes)))
		alert("factorAdded", f.Name)
		writeJSON(log, w, http.StatusCreated, factorToJSON(f.Info()))

	case "email/begin":
		address, err := smtp.ParseAddress(strings.TrimSpace(r.PostForm.Get("address")))
		if err != nil || ownAddress(accName, address) {
			writeError(log, w, http.StatusBadRequest, "invalid_address", "")
			return
		}
		if _, ok, err := emailFactor(ctx, accName); err != nil {
			serverError(err, "looking up email factor")
			return
		} else if ok {
			writeError(log, w, http.StatusConflict, "exists", "")
			return
		}
		key, err := randomToken()
		if err != nil {
			serverError(err, "making code key")
			return
		}
		p := &pending{
			kind:       "enroll",
			clientID:   clientID,
			account:    accName,
			expires:    TimeNow().Add(enrollTokenLifetime),
			factorType: string(store.FactorEmail),
			codeKey:    "enroll:" + key,
			address:    address.String(),
		}
		token, err := pendingAdd(p)
		if err != nil {
			serverError(err, "making enroll token")
			return
		}
		if err := emailCodeSend(ctx, log, accName, t.Email, p.codeKey, p.address); err != nil {
			pendingTake(token, "enroll", clientID, accName)
			writeCodeSendError(log, w, err)
			return
		}
		writeJSON(log, w, http.StatusOK, emailBeginJSON{token})

	case "email/finish":
		token, code := r.PostForm.Get("enroll_token"), r.PostForm.Get("code")
		if code == "" {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		p, ok := pendingTake(token, "enroll", clientID, accName)
		if !ok || p.factorType != string(store.FactorEmail) {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		if !emailCodeCheck(p.codeKey, code) {
			pendingRestore(token, p)
			writeError(log, w, http.StatusBadRequest, "invalid_code", "")
			return
		}
		added(store.Factor{AccountName: accName, Type: store.FactorEmail, Name: maskAddress(p.address), Address: p.address}, "email")

	case "verify/email":
		f, ok, err := emailFactor(ctx, accName)
		if err != nil {
			serverError(err, "looking up email factor")
			return
		} else if !ok {
			writeError(log, w, http.StatusConflict, "no_email_factor", "")
			return
		}
		if err := emailCodeSend(ctx, log, accName, t.Email, "verify:"+accName, f.Address); err != nil {
			writeCodeSendError(log, w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case "verify/begin":
		h.verifyBegin(log, w, r, clientID, t)

	case "verify":
		h.verify(log, w, r, clientID, t)

	default:
		http.NotFound(w, r)
	}
}

// newPasskey verifies the registration of a passkey started with p, and returns
// it as factor to store.
func newPasskey(clientID, accName string, p *pending, cred, origin, name string) (store.Factor, error) {
	wa, _, o, err := relyingParty(clientID, p.rpID, origin)
	if err != nil || o != p.origin {
		return store.Factor{}, errors.New("other origin")
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes([]byte(cred))
	if err != nil {
		return store.Factor{}, fmt.Errorf("parsing credential: %v", err)
	}
	// The user as it was at the start, its handle is in the ceremony.
	user := passkeyUser{account: accName, handle: p.webauthn.UserID, name: p.email}
	c, err := wa.CreateCredential(user, *p.webauthn, parsed)
	if err != nil {
		return store.Factor{}, err
	}
	if !c.Flags.UserVerified {
		return store.Factor{}, errors.New("user not verified")
	}
	var transports []string
	for _, t := range c.Transport {
		transports = append(transports, string(t))
	}
	return store.Factor{
		AccountName:       accName,
		Type:              store.FactorPasskey,
		Name:              name,
		CredentialID:      b64.EncodeToString(c.ID),
		PublicKey:         c.PublicKey,
		SignCount:         c.Authenticator.SignCount,
		Transports:        transports,
		UserHandle:        p.webauthn.UserID,
		AAGUID:            c.Authenticator.AAGUID,
		AttestationType:   c.AttestationType,
		AttestationFormat: c.AttestationFormat,
		BackupEligible:    c.Flags.BackupEligible,
		BackupState:       c.Flags.BackupState,
	}, nil
}
