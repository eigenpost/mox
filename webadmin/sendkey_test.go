package webadmin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

func TestAdminSystemAndSendKeys(t *testing.T) {
	// Saving an account writes domains.conf, so work on a copy.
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
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()

	api := Admin{}

	tneedErrorCode(t, "user:error", func() { api.AccountSystemSave(ctxbg, "bogus", true) })
	api.AccountSystemSave(ctxbg, "mjl", true)
	conf, _ := api.Account(ctxbg, "mjl")
	tcompare(t, conf.System, true)
	api.AccountSystemSave(ctxbg, "mjl", false)
	conf, _ = api.Account(ctxbg, "mjl")
	tcompare(t, conf.System, false)

	tneedErrorCode(t, "user:error", func() { api.SendKeyCreate(ctxbg, "bogus", "app") })
	tneedErrorCode(t, "user:error", func() { api.SendKeyCreate(ctxbg, "mjl", "") })
	key, sk := api.SendKeyCreate(ctxbg, "mjl", "website")
	if !store.IsSendKey(key) || sk.Name != "website" || sk.ID == 0 {
		t.Fatalf("created key %q, %#v", key, sk)
	}
	tneedErrorCode(t, "user:error", func() { api.SendKeyCreate(ctxbg, "mjl", "website") })
	l := api.SendKeys(ctxbg, "mjl")
	tcompare(t, len(l), 1)
	tcompare(t, l[0].Name, "website")

	api.SendKeyRemove(ctxbg, "mjl", sk.ID)
	tcompare(t, len(api.SendKeys(ctxbg, "mjl")), 0)
	tneedErrorCode(t, "user:error", func() { api.SendKeyRemove(ctxbg, "mjl", sk.ID) })

	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctxbg, "mjl", store.SendKeyPrefix+"longenough") })
}
