package store

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"hash"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"xmjl.nl/bstore"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/scram"
)

// An account stored before the upgrade has CRAM-MD5 hash states and SCRAM
// salted passwords, both usable as the password. Opening it keeps only the
// SCRAM keys, derived from the salted passwords, and the bcrypt hash.
func TestPasswordKeysUpgrade(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()

	const password = "testtest"
	bcryptHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	tcheck(t, err, "bcrypt")
	old := Password{Hash: string(bcryptHash)}
	old.CRAMMD5.Ipad = md5.New()
	old.CRAMMD5.Opad = md5.New()
	old.CRAMMD5.Ipad.Write([]byte("ipad"))
	old.CRAMMD5.Opad.Write([]byte("opad"))
	old.SCRAMSHA1 = SCRAM{Salt: scram.MakeRandom(), Iterations: 4096}
	old.SCRAMSHA1.SaltedPassword, err = scram.SaltPassword(sha1.New, password, old.SCRAMSHA1.Salt, 4096)
	tcheck(t, err, "salt password")
	old.SCRAMSHA256 = SCRAM{Salt: scram.MakeRandom(), Iterations: 4096}
	old.SCRAMSHA256.SaltedPassword, err = scram.SaltPassword(sha256.New, password, old.SCRAMSHA256.Salt, 4096)
	tcheck(t, err, "salt password")

	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	err = acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		if _, err := bstore.QueryTx[Password](tx).Delete(); err != nil {
			return err
		}
		if err := tx.Insert(&old); err != nil {
			return err
		}
		up := Upgrade{ID: 1}
		if err := tx.Get(&up); err != nil {
			return err
		}
		up.PasswordKeys = false
		return tx.Update(&up)
	})
	tcheck(t, err, "store old-style password")
	tcheck(t, acc.Close(), "close account")
	acc.WaitClosed()

	acc, err = OpenAccount(log, "mjl", false)
	tcheck(t, err, "reopen account")
	defer func() {
		tcheck(t, acc.Close(), "close account")
		acc.WaitClosed()
	}()

	pw, err := bstore.QueryDB[Password](ctxbg, acc.DB).Get()
	tcheck(t, err, "get password")
	if pw.CRAMMD5.Ipad != nil || pw.CRAMMD5.Opad != nil {
		t.Fatalf("cram-md5 state kept after upgrade")
	}
	for _, x := range []struct {
		name     string
		got, old SCRAM
		h        func() hash.Hash
	}{{"sha1", pw.SCRAMSHA1, old.SCRAMSHA1, sha1.New}, {"sha256", pw.SCRAMSHA256, old.SCRAMSHA256, sha256.New}} {
		if x.got.SaltedPassword != nil {
			t.Fatalf("%s: salted password kept after upgrade", x.name)
		}
		storedKey, serverKey := scram.Keys(x.h, x.old.SaltedPassword)
		if string(x.got.StoredKey) != string(storedKey) || string(x.got.ServerKey) != string(serverKey) {
			t.Fatalf("%s: keys don't match the salted password they came from", x.name)
		}
		if string(x.got.Salt) != string(x.old.Salt) || x.got.Iterations != x.old.Iterations {
			t.Fatalf("%s: salt or iterations changed", x.name)
		}
	}
	if pw.Hash != old.Hash {
		t.Fatalf("bcrypt hash changed")
	}
	a, _, err := OpenEmailAuth(log, "mjl@mox.example", password, false)
	tcheck(t, err, "password still signs in")
	tcheck(t, a.Close(), "close")
}
