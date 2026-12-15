package webadmin

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/config"
	_ "github.com/mjl-/mox/identity" // Makes and sends the alerts.
	"github.com/mjl-/mox/mlog"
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

	_, _, _, err = store.FactorAdd(ctxbg, store.Factor{AccountName: "mjl", Type: store.FactorTOTP, Name: "Phone", TOTPSealed: []byte("x")}, []string{store.RecoveryCodeHash("ABCDEFGHIJKLMNOP")})
	tcheck(t, err, "add factor")
	_, _, _, err = store.FactorAdd(ctxbg, store.Factor{AccountName: "mjl", Type: store.FactorPasskey, Name: "Laptop", CredentialID: "abc", PublicKey: []byte("k")}, nil)
	tcheck(t, err, "add factor")
	_, _, err = store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	s, _, err := store.IdentitySessionAdd(ctxbg, "webmail", "mjl", "mjl@mox.example", "", "")
	tcheck(t, err, "add session")

	tcompare(t, api.FactorAddresses(ctxbg, []string{"mjl@mox.example", "nobody@mox.example", "not an address"}), []string{"mjl@mox.example"})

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

// An administrator adds an app password for the operator's own tools: checked
// like the person's own, reported to the mailbox, removable.
func TestAdminAppPasswordAdd(t *testing.T) {
	os.RemoveAll("../testdata/webadmin/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webadmin/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webadmin/domains.conf")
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
	tneedErrorCode(t, "user:error", func() { api.AppPasswordAdd(ctxbg, "bogus", "importer", "mail") })
	tneedErrorCode(t, "user:error", func() { api.AppPasswordAdd(ctxbg, "mjl", "importer", "everything") })
	tneedErrorCode(t, "user:error", func() { api.AppPasswordAdd(ctxbg, "mjl", "importer", "") })
	tneedErrorCode(t, "user:error", func() { api.AppPasswordAdd(ctxbg, "mjl", "", "mail") })
	tneedErrorCode(t, "user:error", func() { api.AppPasswordAdd(ctxbg, "mjl", strings.Repeat("x", 65), "mail") })

	added := api.AppPasswordAdd(ctxbg, "mjl", "importer", "mail")
	if !strings.HasPrefix(added.Value, store.AppPasswordPrefix) || added.ID <= 0 {
		t.Fatalf("added %#v", added)
	}
	// The name is taken now.
	tneedErrorCode(t, "user:error", func() { api.AppPasswordAdd(ctxbg, "mjl", "importer", "both") })
	l := api.AppPasswords(ctxbg, "mjl")
	tcompare(t, len(l), 1)
	tcompare(t, l[0].ID, added.ID)
	tcompare(t, l[0].Scope, store.AppPasswordMail)

	// It works for mail, not for calendars, and is stored hashed.
	log := mlog.New("webadmin", nil)
	_, err = store.AppPasswordCheck(ctxbg, "mjl", added.Value, store.AppPasswordMail, "")
	tcheck(t, err, "check app password")
	_, err = store.AppPasswordCheck(ctxbg, "mjl", added.Value, store.AppPasswordCalendar, "")
	if err == nil {
		t.Fatalf("mail app password accepted for calendar")
	}
	n, err := bstore.QueryDB[store.AppPassword](ctxbg, store.AuthDB).FilterFn(func(ap store.AppPassword) bool {
		return bytes.Contains(ap.Hash, []byte(added.Value))
	}).Count()
	tcheck(t, err, "looking for value")
	tcompare(t, n, 0)

	// The person is told.
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}()
	var subjects []string
	err = acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
		mb, err := bstore.QueryTx[store.Mailbox](tx).FilterNonzero(store.Mailbox{Name: "Inbox"}).Get()
		if err != nil {
			return err
		}
		return bstore.QueryTx[store.Message](tx).FilterNonzero(store.Message{MailboxID: mb.ID}).ForEach(func(m store.Message) error {
			subjects = append(subjects, m.SubjectBase)
			return nil
		})
	})
	tcheck(t, err, "list inbox")
	tcompare(t, subjects, []string{"new app password"}) // SubjectBase is lower case.

	api.AppPasswordRemove(ctxbg, "mjl", added.ID)
	tcompare(t, len(api.AppPasswords(ctxbg, "mjl")), 0)
	_, err = store.AppPasswordCheck(ctxbg, "mjl", added.Value, store.AppPasswordMail, "")
	if err == nil {
		t.Fatalf("removed app password accepted")
	}
}
