package identity

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mjl-/mox/store"
)

// mailVector is one rendering both this server and the webmail must make:
// testdata/system-mail-vectors.json, kept with the same content in the webmail's
// repository (backend/internal/auth/testdata), never shared as code.
type mailVector struct {
	Name     string            `json:"name"`
	Kind     string            `json:"kind"`
	Language string            `json:"language"`
	Values   map[string]string `json:"values"`
	Look     MailLook          `json:"look"`
	Want     renderedMail      `json:"want"`
}

func TestSystemMailVectors(t *testing.T) {
	buf, err := os.ReadFile("testdata/system-mail-vectors.json")
	tcheck(t, err, "read vectors")
	var vectors []mailVector
	tcheck(t, json.Unmarshal(buf, &vectors), "parse vectors")
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vectors {
		got, err := renderMail(v.Kind, mailLanguage(v.Language), v.Values, v.Look)
		tcheck(t, err, v.Name)
		if got != v.Want {
			t.Errorf("%s:\ngot  %#v\nwant %#v", v.Name, got, v.Want)
		}
	}
}

// Every kind is written in every language, not left to English.
func TestSystemMailTranslated(t *testing.T) {
	for lang, phrases := range mailText {
		for kind, k := range mailKinds {
			parts := []string{"subject", "lead"}
			if !strings.HasPrefix(k.key, "securityNotice.") {
				parts = append(parts, "foot")
			}
			if k.button {
				parts = append(parts, "button")
			}
			for _, p := range parts {
				if phrases[k.key+"."+p] == "" {
					t.Errorf("%s: %s has no %s", lang, kind, p)
				}
			}
		}
		for _, key := range []string{"code", "openLink", "securityNotice.foot", "details.device", "details.ip"} {
			if phrases[key] == "" {
				t.Errorf("%s: no %s", lang, key)
			}
		}
	}
}

func TestSystemMailAlertRender(t *testing.T) {
	values := map[string]string{"name": "Pixel", "device": "Firefox", "ip": "192.0.2.1"}
	m, err := renderMail("factorAdded", "de", values, MailLook{Name: "Beispiel"})
	tcheck(t, err, "render")
	for _, want := range []string{"Zweiter Faktor hinzugefügt", "Pixel", "Gerät: Firefox", "IP-Adresse: 192.0.2.1", "Nicht Sie?"} {
		if !strings.Contains(m.Text, want) || !strings.Contains(m.HTML, want) {
			t.Errorf("rendering lacks %q: %s", want, m.Text)
		}
	}
	if !strings.Contains(m.HTML, ">Beispiel</td>") {
		t.Errorf("no brand name in html")
	}
	if _, err := renderMail("nonsense", "en", nil, MailLook{}); err == nil {
		t.Errorf("unknown kind rendered")
	}
}

// postJSON posts v as JSON with the client's authentication, empty id for none.
func (c *tclient) postJSON(id, secret, path string, v any) tresponse {
	t := c.t
	t.Helper()
	buf, err := json.Marshal(v)
	tcheck(t, err, "marshal")
	req, err := http.NewRequest("POST", c.srv.URL+path, bytes.NewReader(buf))
	tcheck(t, err, "request")
	req.Header.Set("Content-Type", "application/json")
	if id != "" {
		req.SetBasicAuth(id, secret)
	}
	resp, err := http.DefaultClient.Do(req)
	tcheck(t, err, "do")
	defer resp.Body.Close()
	r := tresponse{status: resp.StatusCode}
	if resp.Header.Get("Content-Type") == "application/json" {
		tcheck(t, json.NewDecoder(resp.Body).Decode(&r.body), "decode")
	}
	return r
}

func TestSystemMailEndpoint(t *testing.T) {
	defer setup(t)()
	mb := catchCodes(t)
	c := newTClient(t)
	post := func(path string, v any) tresponse { return c.postJSON("webmail", testSecret, path, v) }

	// Only the app.
	expectStatus(t, c.postJSON("", "", "/identity/system-mail", map[string]any{"kind": "test", "preview": true}), http.StatusUnauthorized)
	expectStatus(t, c.postJSON("webmail", "epcs_wrong", "/identity/system-mail/looks", map[string]any{}), http.StatusUnauthorized)

	// Without looks or languages: English, the default look.
	r := post("/identity/system-mail", map[string]any{"kind": "reset", "account": "alice@example.org", "values": map[string]string{"link": "https://mail.example.org/reset-password#token=a"}, "preview": true})
	expectStatus(t, r, http.StatusOK)
	want, err := renderMail("reset", "en", map[string]string{"link": "https://mail.example.org/reset-password#token=a"}, MailLook{})
	tcheck(t, err, "render")
	if r.str("subject") != want.Subject || r.str("text") != want.Text || r.str("html") != want.HTML {
		t.Fatalf("preview %v", r.body)
	}

	// The webmail hands over the looks and languages.
	expectStatus(t, post("/identity/system-mail/looks", map[string]any{
		"from":    "sys@example.org",
		"default": MailLook{Name: "Mail Service"},
		"looks":   map[string]MailLook{"Example.org": {Name: "Example", Language: "fr"}, "bob@example.org": {Name: "Bob Co"}},
	}), http.StatusNoContent)
	expectStatus(t, post("/identity/system-mail/languages", map[string]any{"languages": map[string]string{"alice@example.org": "de", "nobody@example.org": "it"}}), http.StatusNoContent)

	// Alice's language, her domain's look; Bob's own look and his brand's language.
	r = post("/identity/system-mail", map[string]any{"kind": "test", "account": "alice@example.org", "preview": true})
	if !strings.HasPrefix(r.str("text"), "Testnachricht") || !strings.Contains(r.str("html"), ">Example</td>") {
		t.Fatalf("alice's preview %v", r.body)
	}
	if r := post("/identity/system-mail", map[string]any{"kind": "test", "account": "bob@example.org", "preview": true}); !strings.Contains(r.str("html"), ">Bob Co</td>") || !strings.Contains(r.str("html"), `lang="en"`) {
		t.Fatalf("bob's preview %v", r.body)
	}
	// The language and look asked for win.
	r = post("/identity/system-mail", map[string]any{"kind": "factorsReset", "account": "alice@example.org", "language": "ja", "look": MailLook{Name: "Preview"}, "preview": true})
	if !strings.Contains(r.str("html"), ">Preview</td>") || !strings.Contains(r.str("html"), `lang="ja"`) {
		t.Fatalf("preview %v", r.body)
	}

	// Sending: from the System emails address, as the domain has no noreply here.
	expectStatus(t, post("/identity/system-mail", map[string]any{"kind": "invitation", "to": "new@example.net", "account": "alice@example.org", "values": map[string]string{"link": "https://mail.example.org/invite#token=b", "mailbox": "alice@example.org"}}), http.StatusNoContent)
	sent := mb.sent[len(mb.sent)-1]
	if sent.to != "new@example.net" || !strings.Contains(sent.msg, `From: "Example" <sys@example.org>`) || !strings.Contains(sent.msg, "multipart/alternative") {
		t.Fatalf("sent to %s: %s", sent.to, sent.msg)
	}
	// From an address the administrator tries, when it is one here.
	expectStatus(t, post("/identity/system-mail", map[string]any{"kind": "test", "to": "admin@example.net", "account": "admin@example.net", "from": "bob@example.org"}), http.StatusNoContent)
	if sent := mb.sent[len(mb.sent)-1]; !strings.Contains(sent.msg, `From: "Mail Service" <bob@example.org>`) {
		t.Fatalf("test from %s", sent.msg)
	}

	// Refused: a sender elsewhere, a link that isn't one, a kind there isn't, no recipient.
	expectErr(t, post("/identity/system-mail", map[string]any{"kind": "test", "to": "a@example.net", "from": "x@example.net"}), http.StatusBadRequest, "invalid_address", "from")
	expectErr(t, post("/identity/system-mail", map[string]any{"kind": "reset", "to": "a@example.net", "values": map[string]string{"link": "javascript:alert(1)"}}), http.StatusBadRequest, "invalid_request", "link")
	expectErr(t, post("/identity/system-mail", map[string]any{"kind": "nonsense", "preview": true}), http.StatusBadRequest, "invalid_request", "kind")
	expectErr(t, post("/identity/system-mail", map[string]any{"kind": "test"}), http.StatusBadRequest, "invalid_address", "to")
	// An icon only as an https URL, at most 300 characters.
	for _, icon := range []string{"http://mail.example.org/brand/icon/a", "javascript:alert(1)", "https://mail.example.org/" + strings.Repeat("a", 300)} {
		expectErr(t, post("/identity/system-mail", map[string]any{"kind": "test", "preview": true, "look": MailLook{Icon: icon}}), http.StatusBadRequest, "invalid_request", "look")
		expectErr(t, post("/identity/system-mail/looks", map[string]any{"looks": map[string]MailLook{"example.org": {Icon: icon}}}), http.StatusBadRequest, "invalid_request", "look")
	}

	// A language removed reads as the brand's again.
	expectStatus(t, post("/identity/system-mail/languages", map[string]any{"languages": map[string]string{"alice@example.org": ""}}), http.StatusNoContent)
	if r := post("/identity/system-mail", map[string]any{"kind": "test", "account": "alice@example.org", "preview": true}); !strings.Contains(r.str("html"), `lang="fr"`) {
		t.Fatalf("after removal %v", r.body)
	}

	// The looks and languages outlive a restart.
	tcheck(t, Init(ctxbg), "init")
	if r := post("/identity/system-mail", map[string]any{"kind": "test", "account": "bob@example.org", "preview": true}); !strings.Contains(r.str("html"), ">Bob Co</td>") {
		t.Fatalf("after restart %v", r.body)
	}

	// Alerts come in the person's language and look, into the Inbox without an email factor.
	expectStatus(t, post("/identity/system-mail/languages", map[string]any{"languages": map[string]string{"bob@example.org": "de"}}), http.StatusNoContent)
	store.Alert(log, "bob", store.AlertMessage{Kind: "appPasswordCreated", Values: map[string]string{"name": "Laptop"}})
	expectAlertFrom(t, "bob", "Neues App-Passwort", `"Bob Co" <sys@example.org>`)
	expectAlertSays(t, "bob", "Neues App-Passwort", "Laptop")
}
