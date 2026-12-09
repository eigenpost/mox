package webadmin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

func TestAdminAppPasswords(t *testing.T) {
	// Setting a password may write domains.conf, so work on a copy.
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

	tneedErrorCode(t, "user:error", func() { api.AppPasswords(ctxbg, "bogus") })
	tcompare(t, len(api.AppPasswords(ctxbg, "mjl")), 0)

	_, phone, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	_, _, err = store.AppPasswordCreate(ctxbg, "mjl", "tablet", store.AppPasswordCalendar)
	tcheck(t, err, "create app password")
	l := api.AppPasswords(ctxbg, "mjl")
	tcompare(t, len(l), 2)
	tcompare(t, l[0].Name, "phone")
	tcompare(t, l[0].Scope, store.AppPasswordMail)
	tcompare(t, l[1].Name, "tablet")

	tneedErrorCode(t, "user:error", func() { api.AppPasswordRemove(ctxbg, "bogus", phone.ID) })
	tneedErrorCode(t, "user:error", func() { api.AppPasswordRemove(ctxbg, "mjl", 999) })
	api.AppPasswordRemove(ctxbg, "mjl", phone.ID)
	l = api.AppPasswords(ctxbg, "mjl")
	tcompare(t, len(l), 1)
	tcompare(t, l[0].Name, "tablet")
	tneedErrorCode(t, "user:error", func() { api.AppPasswordRemove(ctxbg, "mjl", phone.ID) })

	// A password can't look like an app password, and setting one removes them all.
	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctxbg, "mjl", store.AppPasswordPrefix+"longenough") })
	api.SetPassword(ctxbg, "mjl", "longenough")
	tcompare(t, len(api.AppPasswords(ctxbg, "mjl")), 0)
}
