package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/mjl-/bstore"
)

// WebmailKeyPrefix starts every webmail key, so a key is recognized before the
// admin password is checked.
const WebmailKeyPrefix = "epwk_"

// WebmailKey signs in to the admin API for only what a webmail beside this server
// needs, see webadmin. There is at most one.
//
// The key is 32 random bytes, so a plain SHA-256 of it is as safe to store as a
// bcrypt hash of a password.
type WebmailKey struct {
	ID      int64
	Hash    []byte    `bstore:"nonzero"` // SHA-256 of the key.
	Created time.Time `bstore:"default now"`
}

// IsWebmailKey returns whether a password given at sign-in is a webmail key.
func IsWebmailKey(s string) bool {
	return strings.HasPrefix(s, WebmailKeyPrefix)
}

// WebmailKeyCreate makes a new webmail key in place of the previous one, and
// returns it. The key is not stored and can't be shown again.
func WebmailKeyCreate(ctx context.Context) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating webmail key: %v", err)
	}
	key := WebmailKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	hash := sha256.Sum256([]byte(key))
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		if _, err := bstore.QueryTx[WebmailKey](tx).Delete(); err != nil {
			return fmt.Errorf("removing previous webmail key: %v", err)
		}
		return tx.Insert(&WebmailKey{Hash: hash[:]})
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// WebmailKeyCheck returns whether key is the current webmail key.
func WebmailKeyCheck(ctx context.Context, key string) (bool, error) {
	if !IsWebmailKey(key) {
		return false, nil
	}
	hash := sha256.Sum256([]byte(key))
	l, err := bstore.QueryDB[WebmailKey](ctx, AuthDB).List()
	if err != nil {
		return false, fmt.Errorf("listing webmail keys: %v", err)
	}
	for _, k := range l {
		if subtle.ConstantTimeCompare(k.Hash, hash[:]) == 1 {
			return true, nil
		}
	}
	return false, nil
}
