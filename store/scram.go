package store

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"time"

	"xmjl.nl/bstore"

	"github.com/mjl-/mox/scram"
)

// SCRAMCredential is a credential of an account that a client may prove to have
// with SCRAM: an app password, a send key, or with both nil the main password.
type SCRAMCredential struct {
	AppPassword *AppPasswordInfo
	SendKey     *SendKeyInfo

	keys SCRAM
}

// Password returns whether this is the main password, which is refused when a
// second factor is required.
func (c SCRAMCredential) Password() bool {
	return c.AppPassword == nil && c.SendKey == nil
}

// scramStored is a credential as stored, with the keys for both hashes.
type scramStored struct {
	SCRAMCredential
	sha1, sha256 SCRAM
}

func (s scramStored) keysFor(h func() hash.Hash) SCRAM {
	if h().Size() == sha256.Size {
		return s.sha256
	}
	return s.sha1
}

func (s SCRAM) usable() bool {
	return len(s.Salt) > 0 && s.Iterations > 0 && len(s.StoredKey) > 0
}

func (s SCRAM) sameSalt(o SCRAM) bool {
	return bytes.Equal(s.Salt, o.Salt) && s.Iterations == o.Iterations
}

// scramStored returns the account's credentials for mail, those without usable
// SCRAM keys too. The order is fixed, see scramSalt.
func (a *Account) scramStored(ctx context.Context) ([]scramStored, error) {
	var l []scramStored
	pw, err := bstore.QueryDB[Password](ctx, a.DB).Get()
	if err == nil {
		l = append(l, scramStored{SCRAMCredential{}, pw.SCRAMSHA1, pw.SCRAMSHA256})
	} else if err != bstore.ErrAbsent {
		return nil, fmt.Errorf("looking up password: %v", err)
	}
	sks, err := bstore.QueryDB[SendKey](ctx, a.DB).SortAsc("ID").List()
	if err != nil {
		return nil, fmt.Errorf("listing send keys: %v", err)
	}
	for _, sk := range sks {
		info := sk.info()
		l = append(l, scramStored{SCRAMCredential{SendKey: &info}, sk.SCRAMSHA1, sk.SCRAMSHA256})
	}
	if AuthDB == nil {
		// Not running as server, e.g. during quickstart. There can't be app passwords yet.
		return l, nil
	}
	aps, err := bstore.QueryDB[AppPassword](ctx, AuthDB).FilterNonzero(AppPassword{AccountName: a.Name}).SortAsc("ID").List()
	if err != nil {
		return nil, fmt.Errorf("listing app passwords: %v", err)
	}
	for _, ap := range aps {
		if ap.Scope.allows(AppPasswordMail) {
			info := ap.info()
			l = append(l, scramStored{SCRAMCredential{AppPassword: &info}, ap.SCRAMSHA1, ap.SCRAMSHA256})
		}
	}
	return l, nil
}

// scramSalt returns the salt and iterations that all credentials of an account
// share, without keys. They must: the server sends them before it can know which
// credential the client has. The first credential with keys sets them. If there is
// none, the result is not usable for deriving keys.
func scramSalt(l []scramStored, h func() hash.Hash) SCRAM {
	for _, s := range l {
		if k := s.keysFor(h); k.usable() {
			return SCRAM{Salt: k.Salt, Iterations: k.Iterations}
		}
	}
	return SCRAM{}
}

// deriveSCRAM returns what is stored to check secret with SCRAM, for both hashes,
// with the salts the account already uses, or new ones. Neither result can stand
// in for the secret.
func (a *Account) deriveSCRAM(ctx context.Context, secret string) (s1, s256 SCRAM, rerr error) {
	l, err := a.scramStored(ctx)
	if err != nil {
		return SCRAM{}, SCRAM{}, err
	}
	derive := func(h func() hash.Hash, iterations int) (SCRAM, error) {
		s := scramSalt(l, h)
		if len(s.Salt) == 0 {
			s = SCRAM{Salt: scram.MakeRandom(), Iterations: iterations}
		}
		salted, err := scram.SaltPassword(h, secret, s.Salt, s.Iterations)
		if err != nil {
			return SCRAM{}, fmt.Errorf("salting secret: %w", err)
		}
		s.StoredKey, s.ServerKey = scram.Keys(h, salted)
		return s, nil
	}
	if s1, err = derive(sha1.New, 2*4096); err != nil {
		return SCRAM{}, SCRAM{}, err
	}
	if s256, err = derive(sha256.New, 4096); err != nil {
		return SCRAM{}, SCRAM{}, err
	}
	return s1, s256, nil
}

// scramStale returns whether the keys of a credential must be derived again
// before SCRAM works for it: it is from before keys were kept for it, or doesn't
// have the account's salt.
func (a *Account) scramStale(ctx context.Context, s1, s256 SCRAM) (bool, error) {
	if !s1.usable() || !s256.usable() {
		return true, nil
	}
	l, err := a.scramStored(ctx)
	if err != nil {
		return false, err
	}
	return !s1.sameSalt(scramSalt(l, sha1.New)) || !s256.sameSalt(scramSalt(l, sha256.New)), nil
}

// SCRAMCredentials returns the credentials a client may sign in with using SCRAM
// with hash h (sha1.New or sha256.New), and the salt and iterations for
// scram.Server.ServerFirst. Send keys are only for submission. If the account has
// no credentials at all, the error is ErrUnknownCredentials. If it has, but none
// with keys for SCRAM, the list is empty.
func (a *Account) SCRAMCredentials(ctx context.Context, h func() hash.Hash, sendKeys bool) (creds []SCRAMCredential, iterations int, salt []byte, rerr error) {
	l, err := a.scramStored(ctx)
	if err != nil {
		return nil, 0, nil, err
	} else if len(l) == 0 {
		return nil, 0, nil, ErrUnknownCredentials
	}
	shared := scramSalt(l, h)
	for _, s := range l {
		if k := s.keysFor(h); k.usable() && k.sameSalt(shared) && (sendKeys || s.SendKey == nil) {
			s.keys = k
			creds = append(creds, s.SCRAMCredential)
		}
	}
	return creds, shared.Iterations, shared.Salt, nil
}

// SCRAMFinish checks the client's final message against each of creds, from
// SCRAMCredentials, and returns the one the client has and the final message for
// the client. Errors are those of scram.Server.Finish. The use of an app password or
// send key is recorded as when it is given itself. The caller still checks
// LoginRefused, and for the main password PasswordLoginRefused.
func (a *Account) SCRAMFinish(ctx context.Context, ss *scram.Server, clientFinal []byte, creds []SCRAMCredential, remoteIP string) (cred SCRAMCredential, serverFinal string, rerr error) {
	invalid := func() (SCRAMCredential, string, error) {
		return SCRAMCredential{}, ss.FinishError(scram.ErrInvalidProof), scram.ErrInvalidProof
	}
	for _, c := range creds {
		final, err := ss.FinishKeys(clientFinal, c.keys.StoredKey, c.keys.ServerKey)
		if errors.Is(err, scram.ErrInvalidProof) {
			continue
		} else if err != nil {
			return SCRAMCredential{}, final, err
		}

		now := time.Now()
		if c.SendKey != nil && now.Sub(c.SendKey.LastUsed) >= time.Minute {
			err = a.sendKeyUpdate(ctx, &SendKey{ID: c.SendKey.ID}, func(sk *SendKey) { sk.LastUsed = now })
		} else if c.AppPassword != nil && (c.AppPassword.LastUsed == nil || now.Sub(*c.AppPassword.LastUsed) >= time.Minute) {
			err = appPasswordUpdate(ctx, &AppPassword{ID: c.AppPassword.ID}, func(ap *AppPassword) {
				ap.LastUsed = now
				ap.LastAddress = remoteIP
			})
		}
		if errors.Is(err, ErrUnknownCredentials) {
			// Removed while we checked it.
			return invalid()
		} else if err != nil {
			return SCRAMCredential{}, "", err
		}
		return c, final, nil
	}
	return invalid()
}
