package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

var errOrigin = errors.New("origin or relying party id not allowed for client")

// relyingParty returns the WebAuthn relying party for a ceremony that a client
// runs at origin with rpID. The origin must be one of the client's Origins, and
// rpID its host or a parent domain of it, as browsers require. It returns the
// origin and rpID in canonical form.
func relyingParty(clientID, rpID, origin string) (*webauthn.WebAuthn, string, string, error) {
	if mox.Conf.Static.Identity == nil {
		return nil, "", "", errOrigin
	}
	client, ok := mox.Conf.Static.Identity.Clients[clientID]
	if !ok {
		return nil, "", "", errOrigin
	}
	o, err := mox.ParseWebOrigin(origin)
	if err != nil {
		return nil, "", "", errOrigin
	}
	var found bool
	for _, co := range client.Origins {
		if cco, err := mox.ParseWebOrigin(co); err == nil && cco == o {
			found = true
			break
		}
	}
	if !found {
		return nil, "", "", errOrigin
	}
	u, err := url.Parse(o)
	if err != nil {
		return nil, "", "", errOrigin
	}
	host := u.Hostname()
	rpID = strings.ToLower(rpID)
	if rpID == "" || strings.ContainsAny(rpID, ":/") || host != rpID && !strings.HasSuffix(host, "."+rpID) {
		return nil, "", "", errOrigin
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         client.Name,
		RPOrigins:             []string{o},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: %v", errOrigin, err)
	}
	return wa, rpID, o, nil
}

// passkeyUser is an account as WebAuthn user, with its passkeys.
type passkeyUser struct {
	account string
	handle  []byte
	name    string
	factors []store.Factor
}

func (u passkeyUser) WebAuthnID() []byte          { return u.handle }
func (u passkeyUser) WebAuthnName() string        { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential {
	var l []webauthn.Credential
	for _, f := range u.factors {
		if f.Type != store.FactorPasskey {
			continue
		}
		l = append(l, credential(f))
	}
	return l
}

// credential returns the WebAuthn credential of a passkey.
func credential(f store.Factor) webauthn.Credential {
	id, _ := b64.DecodeString(f.CredentialID)
	var transports []protocol.AuthenticatorTransport
	for _, t := range f.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	if f.BackupEligible {
		flags |= protocol.FlagBackupEligible
	}
	if f.BackupState {
		flags |= protocol.FlagBackupState
	}
	return webauthn.Credential{
		ID:                id,
		PublicKey:         f.PublicKey,
		AttestationType:   f.AttestationType,
		AttestationFormat: f.AttestationFormat,
		Transport:         transports,
		Flags:             webauthn.NewCredentialFlags(flags),
		Authenticator: webauthn.Authenticator{
			AAGUID:    f.AAGUID,
			SignCount: f.SignCount,
		},
	}
}

// accountPasskeyUser returns the WebAuthn user of an account with its passkeys.
// Without passkeys, a new random user handle is made, for a first passkey.
func accountPasskeyUser(ctx context.Context, accountName, name string) (passkeyUser, error) {
	l, err := store.Factors(ctx, accountName)
	if err != nil {
		return passkeyUser{}, err
	}
	u := passkeyUser{account: accountName, name: name}
	for _, f := range l {
		if f.Type == store.FactorPasskey {
			u.factors = append(u.factors, f)
			if u.handle == nil {
				u.handle = bytes.Clone(f.UserHandle)
			}
		}
	}
	if u.handle == nil {
		u.handle = make([]byte, 16)
		if _, err := rand.Read(u.handle); err != nil {
			return passkeyUser{}, fmt.Errorf("making user handle: %v", err)
		}
	}
	return u, nil
}

// passkeyFactor returns the stored passkey a validated credential is for.
func (u passkeyUser) passkeyFactor(c *webauthn.Credential) (store.Factor, bool) {
	id := b64.EncodeToString(c.ID)
	for _, f := range u.factors {
		if f.CredentialID == id {
			return f, true
		}
	}
	return store.Factor{}, false
}

// passkeyUsed records a passkey assertion that the library validated: a
// signature count that doesn't increase refuses it.
func passkeyUsed(ctx context.Context, f store.Factor, c *webauthn.Credential) error {
	if c.Authenticator.CloneWarning {
		return store.ErrFactorReplay
	}
	return store.FactorPasskeyUse(ctx, f.ID, c.Authenticator.SignCount, c.Flags.BackupState)
}
