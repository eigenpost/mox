package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
)

// FactorType is the kind of a second factor.
type FactorType string

const (
	FactorTOTP    FactorType = "totp"    // Authenticator app, RFC 6238.
	FactorPasskey FactorType = "passkey" // WebAuthn credential.
	FactorEmail   FactorType = "email"   // A code mailed to an address outside the server.
)

var (
	ErrFactorName    = errors.New("factor name must be 1 to 64 characters, without control characters")
	ErrFactorUnknown = errors.New("unknown factor")
	ErrFactorExists  = errors.New("account already has a factor")
	ErrLastFactor    = errors.New("last factor of an account whose domain requires one")
	ErrFactorReplay  = errors.New("code already used")
	ErrRecoveryCode  = errors.New("unknown or used recovery code")
	ErrCredentialID  = errors.New("credential already registered")
	ErrEmailFactor   = errors.New("account already has an email factor")

	// ErrFactorRequired is returned for a sign-in with the main password on a mail
	// protocol, for an account whose domain requires a second factor. The password
	// then only works at the identity service, which asks for the factor.
	ErrFactorRequired = errors.New("second factor required, sign in with an app password")
)

// Factor is a second factor of an account: an authenticator app, a passkey or an
// address that codes are mailed to.
// Kept in the auth database, next to the sessions it protects.
type Factor struct {
	ID          int64
	AccountName string     `bstore:"nonzero,index"`
	Type        FactorType `bstore:"nonzero"`
	Name        string     `bstore:"nonzero"`
	Created     time.Time  `bstore:"nonzero,default now"`
	LastUsed    time.Time  // Zero until first used.

	// TOTP: the secret, sealed with the key in the data directory, so a copy of the
	// database alone can't make codes. LastStep is the time step of the last
	// accepted code: a code is accepted once, so a step at or before it is refused.
	TOTPSealed []byte
	LastStep   int64

	// Passkey. UserHandle is the WebAuthn user id, the same for all passkeys of an
	// account, random and not derived from the account name.
	CredentialID      string `bstore:"index"` // Base64url, raw.
	PublicKey         []byte // COSE.
	SignCount         uint32
	Transports        []string
	UserHandle        []byte
	AAGUID            []byte
	AttestationType   string
	AttestationFormat string
	BackupEligible    bool
	BackupState       bool

	// Email: where codes are mailed, the person's recovery address. One per account.
	Address string
}

// FactorInfo is a factor without its secrets, for listing.
type FactorInfo struct {
	ID       int64
	Type     FactorType
	Name     string
	Created  time.Time
	LastUsed *time.Time // Nil until first used.
}

// Info returns the factor without its secrets.
func (f Factor) Info() FactorInfo {
	var lastUsed *time.Time
	if !f.LastUsed.IsZero() {
		t := f.LastUsed
		lastUsed = &t
	}
	return FactorInfo{f.ID, f.Type, f.Name, f.Created, lastUsed}
}

// RecoveryCode is a one-time code for when the factors are lost. Only its hash is
// kept: sha256 of the trimmed, upper-cased code.
type RecoveryCode struct {
	ID          int64
	AccountName string `bstore:"nonzero,index"`
	Hash        string `bstore:"nonzero"` // Hex.
	Used        time.Time
}

// RecoveryCodeHash returns the hash under which a recovery code is kept.
func RecoveryCodeHash(code string) string {
	h := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return hex.EncodeToString(h[:])
}

// CheckFactorName checks a name given to a factor, the same rules as app
// password names.
func CheckFactorName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 64 || name != strings.TrimSpace(name) {
		return ErrFactorName
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return ErrFactorName
		}
	}
	return nil
}

// Factors lists the factors of an account, oldest first, with their secrets.
func Factors(ctx context.Context, accountName string) ([]Factor, error) {
	if AuthDB == nil {
		return nil, nil
	}
	l, err := bstore.QueryDB[Factor](ctx, AuthDB).FilterNonzero(Factor{AccountName: accountName}).SortAsc("Created", "ID").List()
	if err != nil {
		return nil, fmt.Errorf("listing factors: %v", err)
	}
	return l, nil
}

// FactorInfos lists the factors of an account without secrets, oldest first.
func FactorInfos(ctx context.Context, accountName string) ([]FactorInfo, error) {
	l, err := Factors(ctx, accountName)
	if err != nil {
		return nil, err
	}
	r := make([]FactorInfo, len(l))
	for i, f := range l {
		r[i] = f.Info()
	}
	return r, nil
}

// HasFactor returns whether the account has a second factor. Recovery codes
// alone don't count.
func HasFactor(ctx context.Context, accountName string) (bool, error) {
	if AuthDB == nil {
		return false, nil
	}
	exists, err := bstore.QueryDB[Factor](ctx, AuthDB).FilterNonzero(Factor{AccountName: accountName}).Exists()
	if err != nil {
		return false, fmt.Errorf("looking up factors: %v", err)
	}
	return exists, nil
}

// FactorAccounts returns the names of the accounts with a second factor, in
// one pass over the factors. Recovery codes alone don't count.
func FactorAccounts(ctx context.Context) (map[string]bool, error) {
	r := map[string]bool{}
	if AuthDB == nil {
		return r, nil
	}
	err := bstore.QueryDB[Factor](ctx, AuthDB).ForEach(func(f Factor) error {
		r[f.AccountName] = true
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing factors: %v", err)
	}
	return r, nil
}

// FactorByCredentialID returns the passkey with the WebAuthn credential id.
func FactorByCredentialID(ctx context.Context, credentialID string) (Factor, error) {
	if credentialID == "" {
		return Factor{}, ErrFactorUnknown
	}
	f, err := bstore.QueryDB[Factor](ctx, AuthDB).FilterNonzero(Factor{CredentialID: credentialID}).FilterEqual("Type", FactorPasskey).Get()
	if err == bstore.ErrAbsent {
		return Factor{}, ErrFactorUnknown
	} else if err != nil {
		return Factor{}, fmt.Errorf("looking up passkey: %v", err)
	}
	return f, nil
}

func recoveryReplace(tx *bstore.Tx, accountName string, hashes []string) error {
	if _, err := bstore.QueryTx[RecoveryCode](tx).FilterNonzero(RecoveryCode{AccountName: accountName}).Delete(); err != nil {
		return fmt.Errorf("removing recovery codes: %v", err)
	}
	for _, h := range hashes {
		rc := RecoveryCode{AccountName: accountName, Hash: h}
		if err := tx.Insert(&rc); err != nil {
			return fmt.Errorf("adding recovery code: %v", err)
		}
	}
	return nil
}

// FactorAdd adds a factor to an account; first is set if it is the account's
// first factor. If the account has no unused recovery codes, they are replaced by
// recovery (hashes), when given, and codesAdded is set. An authenticator app comes
// with recovery codes, as people expect; a passkey doesn't, and passes none.
func FactorAdd(ctx context.Context, f Factor, recovery []string) (rf Factor, first, codesAdded bool, rerr error) {
	if err := CheckFactorName(f.Name); err != nil {
		return Factor{}, false, false, err
	}
	f.ID = 0
	if f.Created.IsZero() {
		f.Created = time.Now()
	}
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		if f.Type == FactorPasskey {
			exists, err := bstore.QueryTx[Factor](tx).FilterNonzero(Factor{CredentialID: f.CredentialID}).Exists()
			if err != nil {
				return fmt.Errorf("checking credential id: %v", err)
			} else if exists {
				return ErrCredentialID
			}
		}
		if f.Type == FactorEmail {
			exists, err := bstore.QueryTx[Factor](tx).FilterNonzero(Factor{AccountName: f.AccountName, Type: FactorEmail}).Exists()
			if err != nil {
				return fmt.Errorf("checking email factor: %v", err)
			} else if exists {
				return ErrEmailFactor
			}
		}
		exists, err := bstore.QueryTx[Factor](tx).FilterNonzero(Factor{AccountName: f.AccountName}).Exists()
		if err != nil {
			return fmt.Errorf("looking up factors: %v", err)
		}
		first = !exists
		if len(recovery) > 0 {
			left, err := bstore.QueryTx[RecoveryCode](tx).FilterNonzero(RecoveryCode{AccountName: f.AccountName}).FilterFn(func(rc RecoveryCode) bool { return rc.Used.IsZero() }).Exists()
			if err != nil {
				return fmt.Errorf("looking up recovery codes: %v", err)
			}
			if !left {
				if err := recoveryReplace(tx, f.AccountName, recovery); err != nil {
					return err
				}
				codesAdded = true
			}
		}
		return tx.Insert(&f)
	})
	if err != nil {
		return Factor{}, false, false, err
	}
	return f, first, codesAdded, nil
}

// FactorImport adds a factor made elsewhere with its recovery codes (hashes),
// only while the account has no factor.
func FactorImport(ctx context.Context, f Factor, recoveryHashes []string) (Factor, error) {
	if err := CheckFactorName(f.Name); err != nil {
		return Factor{}, err
	}
	f.ID = 0
	if f.Created.IsZero() {
		f.Created = time.Now()
	}
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		exists, err := bstore.QueryTx[Factor](tx).FilterNonzero(Factor{AccountName: f.AccountName}).Exists()
		if err != nil {
			return fmt.Errorf("looking up factors: %v", err)
		} else if exists {
			return ErrFactorExists
		}
		if err := recoveryReplace(tx, f.AccountName, recoveryHashes); err != nil {
			return err
		}
		return tx.Insert(&f)
	})
	if err != nil {
		return Factor{}, err
	}
	return f, nil
}

// FactorRemove removes a factor of an account. With keepOne, the last factor is
// not removed but ErrLastFactor returned. When the last factor goes, the recovery
// codes go with it: they recover a factor, there is none left.
func FactorRemove(ctx context.Context, accountName string, id int64, keepOne bool) (Factor, error) {
	var f Factor
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		f = Factor{ID: id}
		if err := tx.Get(&f); err == bstore.ErrAbsent || err == nil && f.AccountName != accountName {
			return ErrFactorUnknown
		} else if err != nil {
			return fmt.Errorf("looking up factor: %v", err)
		}
		n, err := bstore.QueryTx[Factor](tx).FilterNonzero(Factor{AccountName: accountName}).Count()
		if err != nil {
			return fmt.Errorf("counting factors: %v", err)
		}
		if n == 1 {
			if keepOne {
				return ErrLastFactor
			}
			if err := recoveryReplace(tx, accountName, nil); err != nil {
				return err
			}
		}
		return tx.Delete(&f)
	})
	return f, err
}

// FactorTOTPUse records the use of an authenticator app code for time step step.
// A step at or before the last accepted one is refused with ErrFactorReplay, so a
// code works once, also when two sign-ins race.
func FactorTOTPUse(ctx context.Context, id int64, step int64) error {
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		f := Factor{ID: id}
		if err := tx.Get(&f); err == bstore.ErrAbsent {
			return ErrFactorUnknown
		} else if err != nil {
			return fmt.Errorf("looking up factor: %v", err)
		}
		if step <= f.LastStep {
			return ErrFactorReplay
		}
		f.LastStep = step
		f.LastUsed = time.Now()
		return tx.Update(&f)
	})
}

// FactorUsed records the use of a factor that keeps no state of its own, an email
// code: only its last use changes.
func FactorUsed(ctx context.Context, id int64) error {
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		f := Factor{ID: id}
		if err := tx.Get(&f); err == bstore.ErrAbsent {
			return ErrFactorUnknown
		} else if err != nil {
			return fmt.Errorf("looking up factor: %v", err)
		}
		f.LastUsed = time.Now()
		return tx.Update(&f)
	})
}

// FactorPasskeyUse records the use of a passkey with the signature count of the
// assertion. A count that doesn't increase, when either is non-zero, means the
// credential may have been copied and is refused with ErrFactorReplay.
func FactorPasskeyUse(ctx context.Context, id int64, signCount uint32, backupState bool) error {
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		f := Factor{ID: id}
		if err := tx.Get(&f); err == bstore.ErrAbsent {
			return ErrFactorUnknown
		} else if err != nil {
			return fmt.Errorf("looking up factor: %v", err)
		}
		if (signCount != 0 || f.SignCount != 0) && signCount <= f.SignCount {
			return ErrFactorReplay
		}
		f.SignCount = signCount
		f.BackupState = backupState
		f.LastUsed = time.Now()
		return tx.Update(&f)
	})
}

// RecoveryCodesReplace replaces all recovery codes of an account by hashes.
func RecoveryCodesReplace(ctx context.Context, accountName string, hashes []string) error {
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		return recoveryReplace(tx, accountName, hashes)
	})
}

// RecoveryCodesLeft returns how many unused recovery codes an account has.
func RecoveryCodesLeft(ctx context.Context, accountName string) (int, error) {
	if AuthDB == nil {
		return 0, nil
	}
	n, err := bstore.QueryDB[RecoveryCode](ctx, AuthDB).FilterNonzero(RecoveryCode{AccountName: accountName}).FilterFn(func(rc RecoveryCode) bool { return rc.Used.IsZero() }).Count()
	if err != nil {
		return 0, fmt.Errorf("counting recovery codes: %v", err)
	}
	return n, nil
}

// RecoveryCodeUse marks the unused recovery code of an account as used, or
// returns ErrRecoveryCode.
func RecoveryCodeUse(ctx context.Context, accountName, code string) error {
	hash := RecoveryCodeHash(code)
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		l, err := bstore.QueryTx[RecoveryCode](tx).FilterNonzero(RecoveryCode{AccountName: accountName}).FilterFn(func(rc RecoveryCode) bool { return rc.Used.IsZero() }).List()
		if err != nil {
			return fmt.Errorf("listing recovery codes: %v", err)
		}
		for _, rc := range l {
			if rc.Hash == hash {
				rc.Used = time.Now()
				return tx.Update(&rc)
			}
		}
		return ErrRecoveryCode
	})
}

// FactorsRemoveAccount removes all factors and recovery codes of an account, and
// the devices seen for it. It returns how many factors it removed.
func FactorsRemoveAccount(ctx context.Context, log mlog.Log, accountName string) (int, error) {
	if AuthDB == nil {
		return 0, nil
	}
	var n int
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		var err error
		n, err = bstore.QueryTx[Factor](tx).FilterNonzero(Factor{AccountName: accountName}).Delete()
		if err != nil {
			return fmt.Errorf("removing factors: %v", err)
		}
		if err := recoveryReplace(tx, accountName, nil); err != nil {
			return err
		}
		if _, err := bstore.QueryTx[IdentityDevice](tx).FilterNonzero(IdentityDevice{AccountName: accountName}).Delete(); err != nil {
			return fmt.Errorf("removing devices: %v", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if n > 0 {
		log.Info("factors removed", slog.String("account", accountName), slog.Int("count", n))
	}
	return n, nil
}

// FactorsReset is the administrator's way out for a person who lost every
// factor: it removes the factors and recovery codes, ends all sessions and
// removes the app passwords, so whoever had any of them has to sign in again,
// and tells the person in their Inbox.
func FactorsReset(ctx context.Context, log mlog.Log, accountName string) error {
	if _, err := FactorsRemoveAccount(ctx, log, accountName); err != nil {
		return err
	}
	if _, err := IdentitySessionsEndAccount(ctx, log, accountName); err != nil {
		return fmt.Errorf("ending sessions: %v", err)
	}
	if _, err := AppPasswordsRemoveAccount(ctx, log, accountName); err != nil {
		return fmt.Errorf("removing app passwords: %v", err)
	}
	log.Info("second factors reset by administrator", slog.String("account", accountName))
	Alert(log, accountName, AlertMessage{
		Subject: "Your second factors were reset",
		What:    "An administrator removed your authenticator apps, passkeys and recovery codes, signed you out everywhere and removed your app passwords.",
	})
	return nil
}

// PasswordLoginRefused returns ErrFactorRequired if the account's domain requires
// a second factor: then the main password signs in only at the identity service,
// and mail protocols take app passwords, send keys and tokens instead. Called
// after the password was checked, so the answer tells nothing to someone without
// it.
func PasswordLoginRefused(accountName string) error {
	if mox.Conf.SecondFactorRequired(accountName) {
		return ErrFactorRequired
	}
	return nil
}

// IdentityDeviceUnseen is how long a device must be away to be new again.
const IdentityDeviceUnseen = 90 * 24 * time.Hour

// IdentityDevice is a device (user agent and address) that signed in to an
// account through the identity service, to tell the person about sign-ins from
// devices not seen before.
type IdentityDevice struct {
	ID          int64
	AccountName string `bstore:"nonzero,unique AccountName+UserAgent+RemoteIP"`
	UserAgent   string
	RemoteIP    string
	LastSeen    time.Time `bstore:"nonzero,default now"`
}

// IdentityDeviceSeen records a sign-in to an account from a device, and returns
// whether the device was not seen for the account in IdentityDeviceUnseen.
func IdentityDeviceSeen(ctx context.Context, accountName, userAgent, remoteIP string) (isNew bool, rerr error) {
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		now := time.Now()
		d, err := bstore.QueryTx[IdentityDevice](tx).FilterNonzero(IdentityDevice{AccountName: accountName}).FilterEqual("UserAgent", userAgent).FilterEqual("RemoteIP", remoteIP).Get()
		if err == bstore.ErrAbsent {
			isNew = true
			d = IdentityDevice{AccountName: accountName, UserAgent: userAgent, RemoteIP: remoteIP, LastSeen: now}
			return tx.Insert(&d)
		} else if err != nil {
			return fmt.Errorf("looking up device: %v", err)
		}
		isNew = now.Sub(d.LastSeen) > IdentityDeviceUnseen
		d.LastSeen = now
		return tx.Update(&d)
	})
	return isNew, err
}

func identityDeviceCleanup(ctx context.Context) error {
	_, err := bstore.QueryDB[IdentityDevice](ctx, AuthDB).FilterLess("LastSeen", time.Now().Add(-IdentityDeviceUnseen)).Delete()
	if err != nil {
		return fmt.Errorf("removing old devices: %v", err)
	}
	return nil
}

// PasskeyUserHandle returns the WebAuthn user handle of an account's passkeys, or nil
// if it has none.
func PasskeyUserHandle(ctx context.Context, accountName string) ([]byte, error) {
	l, err := Factors(ctx, accountName)
	if err != nil {
		return nil, err
	}
	for _, f := range l {
		if f.Type == FactorPasskey && len(f.UserHandle) > 0 {
			return bytes.Clone(f.UserHandle), nil
		}
	}
	return nil, nil
}
