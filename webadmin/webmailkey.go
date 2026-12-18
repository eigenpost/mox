package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/mjl-/sherpa"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/webauth"
)

// webmailFunctions are the functions a session of the webmail key can call. Those
// that could take over or remove an account check more, see xwebmailNewAccount,
// xwebmailSystemAccount and SetPassword.
var webmailFunctions = map[string]bool{
	"LoginPrep": true,
	"Login":     true,
	"Logout":    true,

	// Which domains and accounts there are, and how they are set up.
	"Domains":          true,
	"DomainConfig":     true,
	"DomainLocalparts": true,
	"Account":          true,

	// A person's own junk settings.
	"AccountJunkFilterSave": true,
	"AccountRejectsSave":    true,

	// A mailbox for an invitation, and a forgotten password.
	"AccountAdd":                    true,
	"AccountRemove":                 true,
	"AccountSettingsSave":           true,
	"AccountKeepRetiredPeriodsSave": true,
	"SetPassword":                   true,

	// Mail to people about their account, from a domain's system account.
	"SendKeyCreate": true,
	"SendKeys":      true,
	"SendKeyRemove": true,
}

// webmailSessionCtxKey is set on calls in a session of the webmail key.
var webmailSessionCtxKey ctxKey = "webmailSession"

func isWebmailSession(ctx context.Context) bool {
	v, _ := ctx.Value(webmailSessionCtxKey).(bool)
	return v
}

// respondForbidden answers an API call the webmail key doesn't cover.
func respondForbidden(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	result := map[string]sherpa.Error{"error": {Code: "user:forbidden", Message: "not allowed with the webmail key"}}
	err := json.NewEncoder(w).Encode(result)
	pkglog.Check(err, "writing error response")
}

func xforbidden(message string) {
	panic(&sherpa.Error{Code: "user:forbidden", Message: message})
}

// webmailAdded has the accounts the webmail key added that have no password yet.
var webmailAdded = struct {
	sync.Mutex
	accounts map[string]bool
}{accounts: map[string]bool{}}

func webmailAddedSet(accountName string, added bool) {
	webmailAdded.Lock()
	defer webmailAdded.Unlock()
	if added {
		webmailAdded.accounts[accountName] = true
	} else {
		delete(webmailAdded.accounts, accountName)
	}
}

// xwebmailNewAccount refuses the webmail key an account it didn't just add
// itself: it can set up and take back a new account, but not change the limits of
// an account in use or remove it.
func xwebmailNewAccount(ctx context.Context, accountName string) {
	if !isWebmailSession(ctx) {
		return
	}
	webmailAdded.Lock()
	defer webmailAdded.Unlock()
	if !webmailAdded.accounts[accountName] {
		xforbidden("the webmail key can only do this for an account it just added")
	}
}

// xwebmailSystemAccount refuses the webmail key the send keys of a person's
// account, with which it could send mail as that person.
func xwebmailSystemAccount(ctx context.Context, accountName string) {
	if !isWebmailSession(ctx) {
		return
	}
	if conf, ok := mox.Conf.Account(accountName); !ok || !conf.System {
		xforbidden("the webmail key can only do this for a system account")
	}
}

// WebmailKeyCreate returns a new key that signs in to this API, in place of the
// admin password, for only what a webmail beside this server needs. The previous
// key and its sessions stop working at once. The key is returned only here and
// can't be shown again.
func (Admin) WebmailKeyCreate(ctx context.Context) (key string) {
	key, err := webauth.WebmailKeyCreate(ctx)
	xcheckf(ctx, err, "creating webmail key")
	return key
}
