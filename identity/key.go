// Package identity is mox's identity service: apps configured as clients trade
// an account's password for a session with short-lived access tokens (signed
// JWTs) and a refresh token. The access tokens sign in on IMAP, submission and
// ManageSieve (SASL OAUTHBEARER and XOAUTH2) and CalDAV (HTTP Bearer), so the
// apps don't need to keep the password.
package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

var pkglog = mlog.New("identity", nil)

// KeyFile is the name of the file in the data directory holding the signing
// keys. It is included in backups.
const KeyFile = "identity.key"

// RetiredKeyValid is how long a key replaced by RotateKey still verifies tokens,
// so tokens signed just before the rotation keep working until they expire.
const RetiredKeyValid = time.Hour

// TimeNow gives the time for signing and checking tokens and keys. Tests in this
// and other packages change it, e.g. to make tokens expire.
var TimeNow = time.Now

// keyFile is the JSON stored in KeyFile.
type keyFile struct {
	Keys []storedKey
}

type storedKey struct {
	Seed    []byte // Ed25519 private key seed.
	Created time.Time
	Retired time.Time // Zero for the current key.
}

type signingKey struct {
	kid     string
	private ed25519.PrivateKey
	public  ed25519.PublicKey
	created time.Time
	retired time.Time
}

// The keys in use, the current key last.
var keys struct {
	sync.Mutex
	l []signingKey
}

// Enabled returns whether the identity service is configured. Without it, there
// are no endpoints and tokens are refused.
func Enabled() bool {
	return mox.Conf.Static.Identity != nil
}

func clientName(clientID string) (string, bool) {
	if mox.Conf.Static.Identity == nil {
		return "", false
	}
	c, ok := mox.Conf.Static.Identity.Clients[clientID]
	return c.Name, ok
}

// Init loads the signing keys, making one at first start, and ends the sessions
// of clients no longer configured. Without Identity configured, it only ends
// sessions, so they don't come back when it is configured again.
func Init(ctx context.Context) error {
	log := pkglog.WithContext(ctx)
	if _, err := store.IdentitySessionsEndUnknownClients(ctx, log, func(clientID string) bool {
		_, ok := clientName(clientID)
		return ok
	}); err != nil {
		return fmt.Errorf("ending sessions of removed clients: %v", err)
	}
	if !Enabled() {
		return nil
	}

	if err := initFactorKey(); err != nil {
		return err
	}
	// Read again at first use, from this data directory.
	mailConf.Lock()
	mailConf.loaded = false
	mailConf.Unlock()

	keys.Lock()
	defer keys.Unlock()
	kf, err := readKeyFile()
	if os.IsNotExist(err) {
		log.Info("making identity signing key", slog.String("path", mox.DataDirPath(KeyFile)))
		k, err := newStoredKey()
		if err != nil {
			return err
		}
		kf = keyFile{Keys: []storedKey{k}}
		if err := writeKeyFile(kf); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	l, err := parseKeys(kf)
	if err != nil {
		return err
	}
	keys.l = l
	return nil
}

// RotateKey makes a new signing key for new tokens. The previous key keeps
// verifying tokens for RetiredKeyValid. Keys retired longer ago are dropped.
func RotateKey(ctx context.Context) error {
	log := pkglog.WithContext(ctx)
	keys.Lock()
	defer keys.Unlock()

	kf, err := readKeyFile()
	if err != nil {
		return err
	}
	now := TimeNow()
	var nkf keyFile
	for _, k := range kf.Keys {
		if k.Retired.IsZero() {
			k.Retired = now
		}
		if now.Sub(k.Retired) < RetiredKeyValid {
			nkf.Keys = append(nkf.Keys, k)
		}
	}
	k, err := newStoredKey()
	if err != nil {
		return err
	}
	nkf.Keys = append(nkf.Keys, k)
	l, err := parseKeys(nkf)
	if err != nil {
		return err
	}
	if err := writeKeyFile(nkf); err != nil {
		return err
	}
	keys.l = l
	log.Info("identity signing key rotated", slog.String("kid", l[len(l)-1].kid))
	return nil
}

func newStoredKey() (storedKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return storedKey{}, fmt.Errorf("making signing key: %v", err)
	}
	return storedKey{Seed: seed, Created: TimeNow()}, nil
}

func readKeyFile() (keyFile, error) {
	var kf keyFile
	buf, err := os.ReadFile(mox.DataDirPath(KeyFile))
	if err != nil {
		return kf, err
	}
	if err := json.Unmarshal(buf, &kf); err != nil {
		return kf, fmt.Errorf("parsing %s: %v", KeyFile, err)
	}
	return kf, nil
}

// writeKeyFile replaces the key file in one step, readable only by mox.
func writeKeyFile(kf keyFile) error {
	buf, err := json.MarshalIndent(kf, "", "\t")
	if err != nil {
		return fmt.Errorf("encoding keys: %v", err)
	}
	p := mox.DataDirPath(KeyFile)
	if err := os.MkdirAll(filepath.Dir(p), 0770); err != nil {
		return fmt.Errorf("making data directory: %v", err)
	}
	f, err := os.CreateTemp(filepath.Dir(p), KeyFile+".tmp*") // Mode 0600.
	if err != nil {
		return fmt.Errorf("writing keys: %v", err)
	}
	defer func() {
		if f != nil {
			err := f.Close()
			pkglog.Check(err, "closing temporary key file")
			err = os.Remove(f.Name())
			pkglog.Check(err, "removing temporary key file")
		}
	}()
	if _, err := f.Write(buf); err != nil {
		return fmt.Errorf("writing keys: %v", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing keys: %v", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing key file: %v", err)
	}
	name := f.Name()
	f = nil
	if err := os.Rename(name, p); err != nil {
		err2 := os.Remove(name)
		pkglog.Check(err2, "removing temporary key file")
		return fmt.Errorf("replacing key file: %v", err)
	}
	return nil
}

func parseKeys(kf keyFile) ([]signingKey, error) {
	var l []signingKey
	var current int
	for _, k := range kf.Keys {
		if len(k.Seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("bad key in %s", KeyFile)
		}
		priv := ed25519.NewKeyFromSeed(k.Seed)
		pub := priv.Public().(ed25519.PublicKey)
		h := sha256.Sum256(pub)
		l = append(l, signingKey{
			kid:     base64.RawURLEncoding.EncodeToString(h[:12]),
			private: priv,
			public:  pub,
			created: k.Created,
			retired: k.Retired,
		})
		if k.Retired.IsZero() {
			current++
		}
	}
	if current != 1 || !l[len(l)-1].retired.IsZero() {
		return nil, fmt.Errorf("%s must have one current key, listed last", KeyFile)
	}
	return l, nil
}

// currentKey returns the key to sign new tokens with.
func currentKey() (signingKey, bool) {
	keys.Lock()
	defer keys.Unlock()
	if len(keys.l) == 0 {
		return signingKey{}, false
	}
	return keys.l[len(keys.l)-1], true
}

// validKeys returns the keys that verify tokens now.
func validKeys() []signingKey {
	keys.Lock()
	defer keys.Unlock()
	now := TimeNow()
	var l []signingKey
	for _, k := range keys.l {
		if k.retired.IsZero() || now.Sub(k.retired) < RetiredKeyValid {
			l = append(l, k)
		}
	}
	return l
}
