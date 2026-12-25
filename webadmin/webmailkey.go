package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"

	"xmjl.nl/sherpa"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/webauth"
)

// webmailFunctions are the functions a session of the webmail key can call. A
// webmail shows mail from strangers, so none of them can take over an account.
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
}

// authFunctions are the functions a session of the auth key can call. Those that
// could take over or remove an account check more, see xauthNewAccount,
// xauthSystemAccount and SetPassword.
var authFunctions = map[string]bool{
	"LoginPrep": true,
	"Login":     true,
	"Logout":    true,

	"Domains":          true,
	"DomainConfig":     true,
	"DomainLocalparts": true,
	"Account":          true,

	// A new mailbox starts without copies of refused mail.
	"AccountRejectsSave": true,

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

// serviceFunctions are what a session of a key can call, by its login address.
var serviceFunctions = map[string]map[string]bool{
	webauth.WebmailSession: webmailFunctions,
	webauth.AuthSession:    authFunctions,
}

// authSessionCtxKey is set on calls in a session of the auth key.
var authSessionCtxKey ctxKey = "authSession"

func isAuthSession(ctx context.Context) bool {
	v, _ := ctx.Value(authSessionCtxKey).(bool)
	return v
}

// respondForbidden answers an API call the key signed in with doesn't cover.
func respondForbidden(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	result := map[string]sherpa.Error{"error": {Code: "user:forbidden", Message: "not allowed with this key"}}
	err := json.NewEncoder(w).Encode(result)
	pkglog.Check(err, "writing error response")
}

func xforbidden(message string) {
	panic(&sherpa.Error{Code: "user:forbidden", Message: message})
}

// authAdded has the accounts the auth key added that have no password yet.
var authAdded = struct {
	sync.Mutex
	accounts map[string]bool
}{accounts: map[string]bool{}}

func authAddedSet(accountName string, added bool) {
	authAdded.Lock()
	defer authAdded.Unlock()
	if added {
		authAdded.accounts[accountName] = true
	} else {
		delete(authAdded.accounts, accountName)
	}
}

// xauthNewAccount refuses the auth key an account it didn't just add
// itself: it can set up and take back a new account, but not change the limits of
// an account in use or remove it.
func xauthNewAccount(ctx context.Context, accountName string) {
	if !isAuthSession(ctx) {
		return
	}
	authAdded.Lock()
	defer authAdded.Unlock()
	if !authAdded.accounts[accountName] {
		xforbidden("the auth key can only do this for an account it just added")
	}
}

// xauthSystemAccount refuses the auth key the send keys of a person's
// account, with which it could send mail as that person.
func xauthSystemAccount(ctx context.Context, accountName string) {
	if !isAuthSession(ctx) {
		return
	}
	if conf, ok := mox.Conf.Account(accountName); !ok || !conf.System {
		xforbidden("the auth key can only do this for a system account")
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

// AuthKeyCreate is WebmailKeyCreate for the service that signs people in: its key
// also makes mailboxes, sets passwords and makes send keys of system accounts.
// Once there is one, second factors can only be changed by its holder.
func (Admin) AuthKeyCreate(ctx context.Context) (key string) {
	key, err := webauth.AuthKeyCreate(ctx)
	xcheckf(ctx, err, "creating auth key")
	return key
}
