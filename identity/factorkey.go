package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/mjl-/mox/mox-"
)

// FactorKeyFile is the name of the file in the data directory with the key that
// seals the secrets of authenticator apps, so a copy of the database alone can't
// make codes. It is included in backups: without it, authenticator apps stop
// working.
const FactorKeyFile = "identity-factor.key"

var factorKey struct {
	sync.Mutex
	aead cipher.AEAD
}

// initFactorKey loads the sealing key, making it at first start.
func initFactorKey() error {
	p := mox.DataDirPath(FactorKeyFile)
	buf, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		pkglog.Info("making identity factor key", slog.String("path", p))
		buf = make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return fmt.Errorf("making factor key: %v", err)
		}
		if err := writeFileAtomic(p, buf); err != nil {
			return fmt.Errorf("writing factor key: %v", err)
		}
	} else if err != nil {
		return fmt.Errorf("reading factor key: %v", err)
	}
	if len(buf) != 32 {
		return fmt.Errorf("%s: must be 32 bytes", FactorKeyFile)
	}
	block, err := aes.NewCipher(buf)
	if err != nil {
		return fmt.Errorf("factor key: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("factor key: %v", err)
	}
	factorKey.Lock()
	factorKey.aead = aead
	factorKey.Unlock()
	return nil
}

func factorAEAD() (cipher.AEAD, error) {
	factorKey.Lock()
	defer factorKey.Unlock()
	if factorKey.aead == nil {
		return nil, errors.New("no factor key")
	}
	return factorKey.aead, nil
}

// sealSecret seals an authenticator app secret of an account. The account name
// is bound to it: a sealed secret copied to another account doesn't open.
func sealSecret(accountName string, secret []byte) ([]byte, error) {
	aead, err := factorAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("making nonce: %v", err)
	}
	return aead.Seal(nonce, nonce, secret, []byte("totp\x00"+accountName)), nil
}

func openSecret(accountName string, sealed []byte) ([]byte, error) {
	aead, err := factorAEAD()
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("sealed secret too short")
	}
	n := aead.NonceSize()
	return aead.Open(nil, sealed[:n], sealed[n:], []byte("totp\x00"+accountName))
}

// writeFileAtomic replaces a file in one step, readable only by mox.
func writeFileAtomic(p string, buf []byte) (rerr error) {
	if err := os.MkdirAll(filepath.Dir(p), 0770); err != nil {
		return fmt.Errorf("making directory: %v", err)
	}
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".tmp*") // Mode 0600.
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() {
		if f != nil {
			err := f.Close()
			pkglog.Check(err, "closing temporary file")
		}
		if rerr != nil {
			err := os.Remove(name)
			pkglog.Check(err, "removing temporary file")
		}
	}()
	if _, err := f.Write(buf); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	err = f.Close()
	f = nil
	if err != nil {
		return err
	}
	return os.Rename(name, p)
}
