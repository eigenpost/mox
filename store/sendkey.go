package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/mlog"
)

// SendKeyPrefix starts every send key, so a key is recognized before any
// password check, and a password can never be taken for a key.
const SendKeyPrefix = "epsk_"

var (
	ErrSendKeyName    = errors.New("send key name must be 1 to 64 characters, without control characters")
	ErrSendKeyExists  = errors.New("send key with this name already exists")
	ErrSendKeyUnknown = errors.New("unknown send key")
)

// SendKey lets software submit messages as an account without its password,
// typically for a system account, whose password is refused. A key is only
// accepted on submission, never for reading mail, filters or calendars.
//
// The key is 32 random bytes, so a plain SHA-256 of it is as safe to store as a
// bcrypt hash of a password, and checking it costs microseconds.
type SendKey struct {
	ID       int64
	Name     string    `bstore:"nonzero,unique"` // Which app holds the key, shown in login attempts.
	Hash     []byte    `bstore:"nonzero"`        // SHA-256 of the key.
	Created  time.Time `bstore:"default now"`
	LastUsed time.Time // Zero until first use. Updated at most once a minute.

	// Check the key with SCRAM. Not set for a key from before they were kept, until it
	// is next given itself, with PLAIN or LOGIN: the hash is not enough to derive them.
	SCRAMSHA1   SCRAM
	SCRAMSHA256 SCRAM
}

// SendKeyInfo is a send key without its hash, for listing.
type SendKeyInfo struct {
	ID       int64
	Name     string
	Created  time.Time
	LastUsed time.Time
}

// IsSendKey returns whether a password given at sign-in is a send key.
func IsSendKey(s string) bool {
	return strings.HasPrefix(s, SendKeyPrefix)
}

func sendKeyHash(key string) []byte {
	h := sha256.Sum256([]byte(key))
	return h[:]
}

func checkSendKeyName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 64 || name != strings.TrimSpace(name) {
		return ErrSendKeyName
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return ErrSendKeyName
		}
	}
	return nil
}

// SendKeyCreate adds a send key and returns it. The key is not stored and can't
// be shown again.
func (a *Account) SendKeyCreate(ctx context.Context, name string) (string, SendKeyInfo, error) {
	if err := checkSendKeyName(name); err != nil {
		return "", SendKeyInfo{}, err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", SendKeyInfo{}, fmt.Errorf("generating send key: %v", err)
	}
	key := SendKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	scramSHA1, scramSHA256, err := a.deriveSCRAM(ctx, key)
	if err != nil {
		return "", SendKeyInfo{}, fmt.Errorf("deriving scram keys: %w", err)
	}
	sk := SendKey{Name: name, Hash: sendKeyHash(key), SCRAMSHA1: scramSHA1, SCRAMSHA256: scramSHA256}
	err = a.DB.Write(ctx, func(tx *bstore.Tx) error {
		exists, err := bstore.QueryTx[SendKey](tx).FilterNonzero(SendKey{Name: name}).Exists()
		if err != nil {
			return fmt.Errorf("checking send key name: %v", err)
		} else if exists {
			return ErrSendKeyExists
		}
		return tx.Insert(&sk)
	})
	if err != nil {
		return "", SendKeyInfo{}, err
	}
	return key, sk.info(), nil
}

func (sk SendKey) info() SendKeyInfo {
	return SendKeyInfo{ID: sk.ID, Name: sk.Name, Created: sk.Created, LastUsed: sk.LastUsed}
}

// SendKeys lists the account's send keys by name.
func (a *Account) SendKeys(ctx context.Context) ([]SendKeyInfo, error) {
	l, err := bstore.QueryDB[SendKey](ctx, a.DB).SortAsc("Name").List()
	if err != nil {
		return nil, fmt.Errorf("listing send keys: %v", err)
	}
	r := make([]SendKeyInfo, len(l))
	for i, sk := range l {
		r[i] = sk.info()
	}
	return r, nil
}

// SendKeyRemove removes a send key. It stops working at once: keys are checked
// against the database at every sign-in.
func (a *Account) SendKeyRemove(ctx context.Context, id int64) error {
	return a.DB.Write(ctx, func(tx *bstore.Tx) error {
		err := tx.Delete(&SendKey{ID: id})
		if err == bstore.ErrAbsent {
			return ErrSendKeyUnknown
		}
		return err
	})
}

// sendKeyUpdate changes the stored send key with the ID of sk with fn, and sets sk
// to the result. If it was removed, the error is ErrUnknownCredentials.
func (a *Account) sendKeyUpdate(ctx context.Context, sk *SendKey, fn func(sk *SendKey)) error {
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		if err := tx.Get(sk); err != nil {
			return err
		}
		fn(sk)
		return tx.Update(sk)
	})
	if err == bstore.ErrAbsent {
		return ErrUnknownCredentials
	} else if err != nil {
		return fmt.Errorf("updating send key: %v", err)
	}
	return nil
}

// SendKeyCheck returns the send key matching key, or ErrUnknownCredentials.
func (a *Account) SendKeyCheck(ctx context.Context, key string) (SendKeyInfo, error) {
	if !IsSendKey(key) {
		return SendKeyInfo{}, ErrUnknownCredentials
	}
	hash := sendKeyHash(key)
	l, err := bstore.QueryDB[SendKey](ctx, a.DB).List()
	if err != nil {
		return SendKeyInfo{}, fmt.Errorf("listing send keys: %v", err)
	}
	for _, sk := range l {
		if subtle.ConstantTimeCompare(sk.Hash, hash) != 1 {
			continue
		}
		// A key may be used for every message; writing on each use would cost a
		// database write per message for a timestamp nobody needs to the second.
		now := time.Now()
		if now.Sub(sk.LastUsed) >= time.Minute {
			if err := a.sendKeyUpdate(ctx, &sk, func(sk *SendKey) { sk.LastUsed = now }); err != nil {
				return SendKeyInfo{}, err
			}
		}
		if stale, err := a.scramStale(ctx, sk.SCRAMSHA1, sk.SCRAMSHA256); err != nil {
			return SendKeyInfo{}, err
		} else if stale {
			s1, s256, err := a.deriveSCRAM(ctx, key)
			if err != nil {
				return SendKeyInfo{}, err
			}
			if err := a.sendKeyUpdate(ctx, &sk, func(sk *SendKey) { sk.SCRAMSHA1, sk.SCRAMSHA256 = s1, s256 }); err != nil {
				return SendKeyInfo{}, err
			}
		}
		return sk.info(), nil
	}
	return SendKeyInfo{}, ErrUnknownCredentials
}

// OpenEmailSendKey opens an account for submission with a send key instead of a
// password. The caller then checks LoginRefused like after a password, and lets
// only ErrSystemAccount pass: send keys are for system accounts, LoginDisabled
// still blocks them.
func OpenEmailSendKey(ctx context.Context, log mlog.Log, email, key string) (racc *Account, raccName string, rsk SendKeyInfo, rerr error) {
	acc, accName, _, err := OpenEmail(log, email, false)
	if err != nil {
		return nil, accName, SendKeyInfo{}, err
	}
	defer func() {
		if rerr != nil {
			err := acc.Close()
			log.Check(err, "closing account after send key failure")
		}
	}()

	sk, err := acc.SendKeyCheck(ctx, key)
	if err != nil {
		return nil, accName, SendKeyInfo{}, err
	}
	return acc, accName, sk, nil
}
