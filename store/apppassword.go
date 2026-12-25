package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/mlog"
)

// AppPasswordPrefix starts every app password, so it is recognized before any
// password check: a value with it is only checked as an app password, and a
// main password can never start with it. The check is case-sensitive.
const AppPasswordPrefix = "epap_"

// AppPasswordScope is what an app password may be used for.
type AppPasswordScope string

const (
	AppPasswordMail     AppPasswordScope = "mail"     // IMAP, submission, ManageSieve.
	AppPasswordCalendar AppPasswordScope = "calendar" // CalDAV and CardDAV.
	AppPasswordBoth     AppPasswordScope = "both"
)

var (
	ErrAppPasswordName    = errors.New("app password name must be 1 to 64 characters, without control characters")
	ErrAppPasswordScope   = errors.New("app password scope must be mail, calendar or both")
	ErrAppPasswordExists  = errors.New("app password with this name already exists")
	ErrAppPasswordUnknown = errors.New("unknown app password")
)

// AppPassword lets one device or mail app of a person sign in with its own
// password, limited to what it needs and removable without touching anything
// else. It is kept in the auth database, next to the identity sessions it stands
// in for on devices that can't use them.
//
// The value is 32 random bytes, so a plain SHA-256 of it is as safe to store as
// a bcrypt hash of a password, and checking it costs microseconds.
type AppPassword struct {
	ID          int64
	AccountName string           `bstore:"nonzero,unique AccountName+Name"`
	Name        string           `bstore:"nonzero"` // Shown in login attempts as the client.
	Scope       AppPasswordScope `bstore:"nonzero"`
	Hash        []byte           `bstore:"nonzero"` // SHA-256 of the value.
	Created     time.Time        `bstore:"nonzero,default now"`
	LastUsed    time.Time        // Zero until first use. Updated at most once a minute.
	LastAddress string           // Client address at last use, written with LastUsed.

	// Check the value with SCRAM, for a scope with mail. Not set for an app password
	// from before they were kept, until it is next given itself, with PLAIN or LOGIN:
	// the hash is not enough to derive them.
	SCRAMSHA1   SCRAM
	SCRAMSHA256 SCRAM
}

// AppPasswordInfo is an app password without its hash, for listing.
type AppPasswordInfo struct {
	ID          int64
	Name        string
	Scope       AppPasswordScope
	Created     time.Time
	LastUsed    *time.Time // Nil until first used.
	LastAddress string
}

func (ap AppPassword) info() AppPasswordInfo {
	var lastUsed *time.Time
	if !ap.LastUsed.IsZero() {
		t := ap.LastUsed
		lastUsed = &t
	}
	return AppPasswordInfo{ap.ID, ap.Name, ap.Scope, ap.Created, lastUsed, ap.LastAddress}
}

// IsAppPassword returns whether a password given at sign-in is an app password.
func IsAppPassword(s string) bool {
	return strings.HasPrefix(s, AppPasswordPrefix)
}

func appPasswordHash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func checkAppPasswordName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 64 || name != strings.TrimSpace(name) {
		return ErrAppPasswordName
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return ErrAppPasswordName
		}
	}
	return nil
}

// Valid returns whether the scope is one of the known scopes.
func (s AppPasswordScope) Valid() bool {
	return s == AppPasswordMail || s == AppPasswordCalendar || s == AppPasswordBoth
}

// allows returns whether an app password of scope s may be used for need, mail
// or calendar.
func (s AppPasswordScope) allows(need AppPasswordScope) bool {
	return s == AppPasswordBoth || s == need
}

// AppPasswordCreate adds an app password for an account and returns its value,
// which is not stored and can't be shown again.
func AppPasswordCreate(ctx context.Context, accountName, name string, scope AppPasswordScope) (string, AppPasswordInfo, error) {
	if err := checkAppPasswordName(name); err != nil {
		return "", AppPasswordInfo{}, err
	}
	if !scope.Valid() {
		return "", AppPasswordInfo{}, ErrAppPasswordScope
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", AppPasswordInfo{}, fmt.Errorf("generating app password: %v", err)
	}
	value := AppPasswordPrefix + base64.RawURLEncoding.EncodeToString(buf)
	ap := AppPassword{AccountName: accountName, Name: name, Scope: scope, Hash: appPasswordHash(value), Created: time.Now()}
	if scope.allows(AppPasswordMail) {
		log := mlog.New("store", nil)
		acc, err := OpenAccount(log, accountName, false)
		if err != nil {
			return "", AppPasswordInfo{}, fmt.Errorf("opening account: %w", err)
		}
		ap.SCRAMSHA1, ap.SCRAMSHA256, err = acc.deriveSCRAM(ctx, value)
		cerr := acc.Close()
		log.Check(cerr, "closing account after deriving scram keys")
		if err != nil {
			return "", AppPasswordInfo{}, fmt.Errorf("deriving scram keys: %w", err)
		}
	}
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		exists, err := bstore.QueryTx[AppPassword](tx).FilterNonzero(AppPassword{AccountName: accountName, Name: name}).Exists()
		if err != nil {
			return fmt.Errorf("checking app password name: %v", err)
		} else if exists {
			return ErrAppPasswordExists
		}
		return tx.Insert(&ap)
	})
	if err != nil {
		return "", AppPasswordInfo{}, err
	}
	return value, ap.info(), nil
}

// AppPasswordCreatedAlert tells the person of an account about a new app
// password, made by them or by an administrator.
func AppPasswordCreatedAlert(log mlog.Log, accountName string, ap AppPasswordInfo, address, device string) {
	Alert(log, accountName, AlertMessage{Kind: "appPasswordCreated", Values: map[string]string{"name": ap.Name}, Address: address, Device: device})
}

// AppPasswords lists an account's app passwords, oldest first.
func AppPasswords(ctx context.Context, accountName string) ([]AppPasswordInfo, error) {
	l, err := bstore.QueryDB[AppPassword](ctx, AuthDB).FilterNonzero(AppPassword{AccountName: accountName}).SortAsc("Created", "ID").List()
	if err != nil {
		return nil, fmt.Errorf("listing app passwords: %v", err)
	}
	r := make([]AppPasswordInfo, len(l))
	for i, ap := range l {
		r[i] = ap.info()
	}
	return r, nil
}

// AppPasswordRemove removes an app password of an account. It stops working for
// new sign-ins at once: app passwords are checked against the database at every
// sign-in. An id of another account is ErrAppPasswordUnknown, like an unknown id.
func AppPasswordRemove(ctx context.Context, accountName string, id int64) error {
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		ap := AppPassword{ID: id}
		if err := tx.Get(&ap); err == bstore.ErrAbsent || err == nil && ap.AccountName != accountName {
			return ErrAppPasswordUnknown
		} else if err != nil {
			return fmt.Errorf("looking up app password: %v", err)
		}
		return tx.Delete(&ap)
	})
}

// AppPasswordsRemoveAccount removes all app passwords of an account, when its
// password changes or the account is removed. It returns how many it removed.
func AppPasswordsRemoveAccount(ctx context.Context, log mlog.Log, accountName string) (int, error) {
	if AuthDB == nil {
		// Not running as server, e.g. during quickstart. There can't be app passwords yet.
		return 0, nil
	}
	n, err := bstore.QueryDB[AppPassword](ctx, AuthDB).FilterNonzero(AppPassword{AccountName: accountName}).Delete()
	if err != nil {
		return 0, fmt.Errorf("removing app passwords: %v", err)
	}
	if n > 0 {
		log.Info("app passwords removed", slog.String("account", accountName), slog.Int("count", n))
	}
	return n, nil
}

// appPasswordUpdate changes the stored app password with the ID of ap with fn, and
// sets ap to the result. If it was removed, the error is ErrUnknownCredentials.
func appPasswordUpdate(ctx context.Context, ap *AppPassword, fn func(ap *AppPassword)) error {
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		if err := tx.Get(ap); err != nil {
			return err
		}
		fn(ap)
		return tx.Update(ap)
	})
	if err == bstore.ErrAbsent {
		return ErrUnknownCredentials
	} else if err != nil {
		return fmt.Errorf("updating app password: %v", err)
	}
	return nil
}

// AppPasswordCheck returns the app password of the account matching value that
// may be used for need (mail or calendar), or ErrUnknownCredentials. Its last use
// is recorded with remoteIP, at most once a minute.
func AppPasswordCheck(ctx context.Context, accountName, value string, need AppPasswordScope, remoteIP string) (AppPasswordInfo, error) {
	ap, err := appPasswordCheck(ctx, accountName, value, need, remoteIP)
	if err != nil {
		return AppPasswordInfo{}, err
	}
	return ap.info(), nil
}

func appPasswordCheck(ctx context.Context, accountName, value string, need AppPasswordScope, remoteIP string) (AppPassword, error) {
	if !IsAppPassword(value) || AuthDB == nil {
		return AppPassword{}, ErrUnknownCredentials
	}
	hash := appPasswordHash(value)
	l, err := bstore.QueryDB[AppPassword](ctx, AuthDB).FilterNonzero(AppPassword{AccountName: accountName}).List()
	if err != nil {
		return AppPassword{}, fmt.Errorf("listing app passwords: %v", err)
	}
	for _, ap := range l {
		if subtle.ConstantTimeCompare(ap.Hash, hash) != 1 {
			continue
		}
		if !ap.Scope.allows(need) {
			return AppPassword{}, ErrUnknownCredentials
		}
		// Mail apps sign in for every connection, often several at once; a write for
		// each would cost more than a last-used time to the minute is worth.
		now := time.Now()
		if now.Sub(ap.LastUsed) >= time.Minute {
			err := appPasswordUpdate(ctx, &ap, func(ap *AppPassword) {
				ap.LastUsed = now
				ap.LastAddress = remoteIP
			})
			if err != nil {
				return AppPassword{}, err
			}
		}
		return ap, nil
	}
	return AppPassword{}, ErrUnknownCredentials
}

// OpenEmailAppPassword opens the account of email, any address of the account,
// with an app password that may be used for need (mail or calendar), instead of
// the account password. The caller then checks LoginRefused like after a
// password: system and disabled accounts are refused for app passwords too.
func OpenEmailAppPassword(ctx context.Context, log mlog.Log, email, value string, need AppPasswordScope, remoteIP string) (racc *Account, raccName string, rap AppPasswordInfo, rerr error) {
	if !IsAppPassword(value) {
		return nil, "", AppPasswordInfo{}, ErrUnknownCredentials
	}
	acc, accName, _, err := OpenEmail(log, email, false)
	if err != nil {
		return nil, accName, AppPasswordInfo{}, err
	}
	defer func() {
		if rerr != nil {
			err := acc.Close()
			log.Check(err, "closing account after app password failure")
		}
	}()

	ap, err := appPasswordCheck(ctx, acc.Name, value, need, remoteIP)
	if err != nil {
		return nil, accName, AppPasswordInfo{}, err
	}
	if ap.Scope.allows(AppPasswordMail) {
		if stale, err := acc.scramStale(ctx, ap.SCRAMSHA1, ap.SCRAMSHA256); err != nil {
			return nil, accName, AppPasswordInfo{}, err
		} else if stale {
			s1, s256, err := acc.deriveSCRAM(ctx, value)
			if err != nil {
				return nil, accName, AppPasswordInfo{}, err
			}
			if err := appPasswordUpdate(ctx, &ap, func(ap *AppPassword) { ap.SCRAMSHA1, ap.SCRAMSHA256 = s1, s256 }); err != nil {
				return nil, accName, AppPasswordInfo{}, err
			}
		}
	}
	return acc, accName, ap.info(), nil
}
