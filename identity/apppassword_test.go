package identity

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/store"
)

func TestAppPasswordEndpoints(t *testing.T) {
	defer setup(t)()

	srv := httptest.NewServer(Handler(false))
	defer srv.Close()

	type response struct {
		status int
		body   any
	}
	do := func(path, id, secret string, form url.Values) response {
		t.Helper()
		req, err := http.NewRequest("POST", srv.URL+path, strings.NewReader(form.Encode()))
		tcheck(t, err, "request")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			req.SetBasicAuth(id, secret)
		}
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		defer resp.Body.Close()
		r := response{resp.StatusCode, nil}
		if resp.Header.Get("Content-Type") == "application/json" {
			tcheck(t, json.NewDecoder(resp.Body).Decode(&r.body), "decode response")
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("cache-control %q", cc)
		}
		return r
	}
	expectError := func(r response, status int, code string) {
		t.Helper()
		m, _ := r.body.(map[string]any)
		if r.status != status || m["error"] != code {
			t.Fatalf("got %d %v, want %d %s", r.status, r.body, status, code)
		}
	}

	_, alice, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")
	bobSession, bob, _, err := NewSession(ctxbg, "webmail", "bob", "bob@example.org", "", "")
	tcheck(t, err, "new session")
	_, aliceOther, _, err := NewSession(ctxbg, "other", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")

	form := func(token string, kv ...string) url.Values {
		v := url.Values{"access_token": {token}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	// Client authentication first.
	expectError(do("/identity/app-passwords/list", "", "", form(alice)), http.StatusUnauthorized, "invalid_client")
	expectError(do("/identity/app-passwords/list", "webmail", otherSecret, form(alice)), http.StatusUnauthorized, "invalid_client")
	// Bad tokens.
	expectError(do("/identity/app-passwords/list", "webmail", testSecret, form("")), http.StatusUnauthorized, "invalid_token")
	expectError(do("/identity/app-passwords/list", "webmail", testSecret, form("bogus")), http.StatusUnauthorized, "invalid_token")
	// A token of another app.
	expectError(do("/identity/app-passwords/list", "webmail", testSecret, form(aliceOther)), http.StatusUnauthorized, "invalid_token")
	// Expired.
	TimeNow = func() time.Time { return time.Now().Add(time.Hour) }
	expectError(do("/identity/app-passwords/list", "webmail", testSecret, form(alice)), http.StatusUnauthorized, "invalid_token")
	TimeNow = time.Now
	// GET is not allowed.
	if resp, err := http.Get(srv.URL + "/identity/app-passwords/list"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("get: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}

	// Empty list.
	r := do("/identity/app-passwords/list", "webmail", testSecret, form(alice))
	if l, ok := r.body.([]any); r.status != http.StatusOK || !ok || len(l) != 0 {
		t.Fatalf("empty list: %d %v", r.status, r.body)
	}

	// Create.
	expectError(do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "", "scope", "mail")), http.StatusBadRequest, "invalid_request")
	expectError(do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", strings.Repeat("x", 65), "scope", "mail")), http.StatusBadRequest, "invalid_request")
	expectError(do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "phone", "scope", "all")), http.StatusBadRequest, "invalid_request")
	expectError(do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "phone")), http.StatusBadRequest, "invalid_request")
	r = do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "phone", "scope", "mail"))
	created, _ := r.body.(map[string]any)
	if r.status != http.StatusCreated || created["name"] != "phone" || created["scope"] != "mail" || created["lastUsed"] != nil || !store.IsAppPassword(fmt.Sprint(created["password"])) {
		t.Fatalf("create: %d %v", r.status, r.body)
	}
	if _, err := time.Parse(time.RFC3339, fmt.Sprint(created["created"])); err != nil {
		t.Fatalf("created time: %v", err)
	}
	value := created["password"].(string)
	id := fmt.Sprint(int64(created["id"].(float64)))
	expectError(do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "phone", "scope", "calendar")), http.StatusConflict, "exists")
	r = do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "tablet", "scope", "both"))
	if r.status != http.StatusCreated {
		t.Fatalf("create second: %d %v", r.status, r.body)
	}
	// The same name for another account is fine.
	r = do("/identity/app-passwords/create", "webmail", testSecret, form(bob, "name", "phone", "scope", "calendar"))
	if r.status != http.StatusCreated {
		t.Fatalf("create for bob: %d %v", r.status, r.body)
	}

	// The value signs in, once used it has a last use.
	_, err = store.AppPasswordCheck(ctxbg, "alice", value, store.AppPasswordMail, "192.0.2.1")
	tcheck(t, err, "check app password")

	// List, oldest first, without values.
	r = do("/identity/app-passwords/list", "webmail", testSecret, form(alice))
	l, _ := r.body.([]any)
	if r.status != http.StatusOK || len(l) != 2 {
		t.Fatalf("list: %d %v", r.status, r.body)
	}
	first := l[0].(map[string]any)
	if first["name"] != "phone" || first["lastAddress"] != "192.0.2.1" || first["password"] != nil || l[1].(map[string]any)["name"] != "tablet" || l[1].(map[string]any)["lastUsed"] != nil {
		t.Fatalf("list %v", l)
	}
	for _, k := range []string{"id", "name", "scope", "created", "lastUsed", "lastAddress"} {
		if _, ok := first[k]; !ok {
			t.Fatalf("list entry without %s: %v", k, first)
		}
	}
	if _, err := time.Parse(time.RFC3339, fmt.Sprint(first["lastUsed"])); err != nil {
		t.Fatalf("last used time: %v", err)
	}

	// Remove: not another account's, not unknown.
	expectError(do("/identity/app-passwords/remove", "webmail", testSecret, form(bob, "id", id)), http.StatusNotFound, "not_found")
	expectError(do("/identity/app-passwords/remove", "webmail", testSecret, form(alice, "id", "999")), http.StatusNotFound, "not_found")
	expectError(do("/identity/app-passwords/remove", "webmail", testSecret, form(alice, "id", "x")), http.StatusBadRequest, "invalid_request")
	if r := do("/identity/app-passwords/remove", "webmail", testSecret, form(alice, "id", id)); r.status != http.StatusNoContent {
		t.Fatalf("remove: %d %v", r.status, r.body)
	}
	if _, err := store.AppPasswordCheck(ctxbg, "alice", value, store.AppPasswordMail, ""); err == nil {
		t.Fatalf("removed app password still works")
	}
	expectError(do("/identity/app-passwords/remove", "webmail", testSecret, form(alice, "id", id)), http.StatusNotFound, "not_found")

	// An ended session's token.
	tcheck(t, store.IdentitySessionEnd(ctxbg, log, "webmail", bobSession.SessionID), "end session")
	expectError(do("/identity/app-passwords/list", "webmail", testSecret, form(bob)), http.StatusUnauthorized, "invalid_token")

	// Never at the token endpoint, as the password.
	r = do("/identity/app-passwords/create", "webmail", testSecret, form(alice, "name", "laptop", "scope", "both"))
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d %v", r.status, r.body)
	}
	laptop := r.body.(map[string]any)["password"].(string)
	r = do("/identity/token", "webmail", testSecret, url.Values{"grant_type": {"password"}, "username": {"alice@example.org"}, "password": {laptop}})
	if m, _ := r.body.(map[string]any); r.status != http.StatusBadRequest || m["error"] != "invalid_grant" || m["reason"] != "credentials" {
		t.Fatalf("app password at token endpoint: %d %v", r.status, r.body)
	}
}
