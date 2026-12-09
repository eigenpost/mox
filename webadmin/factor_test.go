package webadmin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

func TestAdminFactors(t *testing.T) {
	// Saving the domain setting writes domains.conf, so work on a copy.
	dir := t.TempDir()
	for _, name := range []string{"mox.conf", "domains.conf"} {
		buf, err := os.ReadFile(filepath.Join("../testdata/webadmin", name))
		tcheck(t, err, "read config")
		err = os.WriteFile(filepath.Join(dir, name), buf, 0o600)
		tcheck(t, err, "write config")
	}
	mox.ConfigStaticPath = filepath.Join(dir, "mox.conf")
	mox.ConfigDynamicPath = filepath.Join(dir, "domains.conf")
	mox.MustLoadConfig(true, false)
	mox.Conf.Static.Identity = &config.Identity{}
	defer func() { mox.Conf.Static.Identity = nil }()
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()

	api := Admin{}

	tneedErrorCode(t, "user:error", func() { api.Factors(ctxbg, "bogus") })
	tneedErrorCode(t, "user:error", func() { api.FactorsReset(ctxbg, "bogus") })
	tcompare(t, len(api.Factors(ctxbg, "mjl")), 0)

	_, _, err = store.FactorAdd(ctxbg, store.Factor{AccountName: "mjl", Type: store.FactorTOTP, Name: "Phone", TOTPSealed: []byte("x")}, []string{store.RecoveryCodeHash("ABCDEFGHIJKLMNOP")})
	tcheck(t, err, "add factor")
	_, _, err = store.FactorAdd(ctxbg, store.Factor{AccountName: "mjl", Type: store.FactorPasskey, Name: "Laptop", CredentialID: "abc", PublicKey: []byte("k")}, nil)
	tcheck(t, err, "add factor")
	_, _, err = store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	s, _, err := store.IdentitySessionAdd(ctxbg, "webmail", "mjl", "mjl@mox.example", "", "")
	tcheck(t, err, "add session")

	l := api.Factors(ctxbg, "mjl")
	tcompare(t, len(l), 2)
	tcompare(t, l[0].Name, "Phone")
	tcompare(t, l[0].Type, store.FactorTOTP)
	tcompare(t, l[1].Type, store.FactorPasskey)

	api.FactorsReset(ctxbg, "mjl")
	tcompare(t, len(api.Factors(ctxbg, "mjl")), 0)
	n, err := store.RecoveryCodesLeft(ctxbg, "mjl")
	tcheck(t, err, "recovery codes")
	tcompare(t, n, 0)
	tcompare(t, len(api.AppPasswords(ctxbg, "mjl")), 0)
	tcompare(t, store.IdentitySessionEnded(s.SessionID), true)

	tneedErrorCode(t, "user:error", func() { api.DomainSecondFactorSave(ctxbg, "mox.example", "sometimes") })
	api.DomainSecondFactorSave(ctxbg, "mox.example", "required")
	d := mox.Conf.Dynamic.Domains["mox.example"]
	tcompare(t, d.SecondFactor, "required")
	api.DomainSecondFactorSave(ctxbg, "mox.example", "optional")
	tcompare(t, mox.Conf.Dynamic.Domains["mox.example"].SecondFactor, "optional")
}
