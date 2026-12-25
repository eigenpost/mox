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

	"xmjl.nl/bstore"
)

// WebmailKeyPrefix starts every webmail key, so a key is recognized before the
// admin password is checked.
const WebmailKeyPrefix = "epwk_"

// AuthKeyPrefix starts every auth key.
const AuthKeyPrefix = "epak_"

// WebmailKey signs in to the admin API for only what a webmail beside this server
// needs, or with Auth, what the service that signs its people in needs, see
// webadmin. There is at most one of each.
//
// The key is 32 random bytes, so a plain SHA-256 of it is as safe to store as a
// bcrypt hash of a password.
type WebmailKey struct {
	ID      int64
	Hash    []byte    `bstore:"nonzero"` // SHA-256 of the key.
	Created time.Time `bstore:"default now"`
	Auth    bool
}

// IsWebmailKey returns whether a password given at sign-in is a webmail key.
func IsWebmailKey(s string) bool {
	return strings.HasPrefix(s, WebmailKeyPrefix)
}

// IsAuthKey returns whether a password given at sign-in is an auth key.
func IsAuthKey(s string) bool {
	return strings.HasPrefix(s, AuthKeyPrefix)
}

// WebmailKeyCreate makes a new webmail key in place of the previous one, and
// returns it. The key is not stored and can't be shown again.
func WebmailKeyCreate(ctx context.Context) (string, error) {
	return serviceKeyCreate(ctx, WebmailKeyPrefix, false)
}

// AuthKeyCreate is WebmailKeyCreate for the auth key.
func AuthKeyCreate(ctx context.Context) (string, error) {
	return serviceKeyCreate(ctx, AuthKeyPrefix, true)
}

func serviceKeyCreate(ctx context.Context, prefix string, auth bool) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating key: %v", err)
	}
	key := prefix + base64.RawURLEncoding.EncodeToString(buf)
	hash := sha256.Sum256([]byte(key))
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		if _, err := bstore.QueryTx[WebmailKey](tx).FilterEqual("Auth", auth).Delete(); err != nil {
			return fmt.Errorf("removing previous key: %v", err)
		}
		return tx.Insert(&WebmailKey{Hash: hash[:], Auth: auth})
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// ServiceKeyCheck returns whether key is the current webmail or auth key; its prefix
// says which.
func ServiceKeyCheck(ctx context.Context, key string) (bool, error) {
	if !IsWebmailKey(key) && !IsAuthKey(key) {
		return false, nil
	}
	hash := sha256.Sum256([]byte(key))
	l, err := bstore.QueryDB[WebmailKey](ctx, AuthDB).List()
	if err != nil {
		return false, fmt.Errorf("listing keys: %v", err)
	}
	for _, k := range l {
		if subtle.ConstantTimeCompare(k.Hash, hash[:]) == 1 {
			return true, nil
		}
	}
	return false, nil
}

// AuthKeyExists returns whether there is an auth key, so what only its holder may
// do can be refused to others.
func AuthKeyExists(ctx context.Context) (bool, error) {
	return bstore.QueryDB[WebmailKey](ctx, AuthDB).FilterEqual("Auth", true).Exists()
}
