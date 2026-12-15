package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/autocert"

	"github.com/mjl-/mox/autotls"
	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// testChain makes a CA and a leaf for host signed by it, with keys of the kind
// given, and returns the CA in PEM and the leaf as a TLS certificate with the
// chain the server would send.
func testChain(t *testing.T, host string, newKey func() crypto.Signer) (caPEM []byte, leaf tls.Certificate) {
	t.Helper()
	caKey := newKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	tcheck(t, err, "ca")
	ca, err := x509.ParseCertificate(caDER)
	tcheck(t, err, "parse ca")
	leafKey := newKey()
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	tcheck(t, err, "leaf")
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}
}

func ecdsaKey() crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func rsaKey() crypto.Signer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}

// TestSignCMS checks the signature as a device would, with OpenSSL: the content
// comes back out, and the signer chains to the CA.
func TestSignCMS(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found")
	}
	content := []byte("<plist>profile & co</plist>\n")
	for _, tc := range []struct {
		name string
		key  func() crypto.Signer
	}{{"ecdsa", ecdsaKey}, {"rsa", rsaKey}} {
		t.Run(tc.name, func(t *testing.T) {
			caPEM, leaf := testChain(t, "mail.example.org", tc.key)
			der, err := signCMS(content, leaf.Certificate, leaf.PrivateKey.(crypto.Signer), time.Now())
			tcheck(t, err, "sign")

			dir := t.TempDir()
			in := filepath.Join(dir, "profile.der")
			caFile := filepath.Join(dir, "ca.pem")
			tcheck(t, os.WriteFile(in, der, 0o600), "write")
			tcheck(t, os.WriteFile(caFile, caPEM, 0o600), "write ca")
			cmd := exec.Command("openssl", "cms", "-verify", "-inform", "DER", "-in", in, "-CAfile", caFile, "-purpose", "any")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("openssl verify: %v: %s", err, stderr.String())
			}
			if !bytes.Equal(out, content) {
				t.Fatalf("content out %q, want %q", out, content)
			}

			// Another CA doesn't vouch for it.
			otherPEM, _ := testChain(t, "mail.example.org", tc.key)
			tcheck(t, os.WriteFile(caFile, otherPEM, 0o600), "write other ca")
			if err := exec.Command("openssl", "cms", "-verify", "-inform", "DER", "-in", in, "-CAfile", caFile, "-purpose", "any").Run(); err == nil {
				t.Fatalf("verified with another CA")
			}
		})
	}
}

// publicListener gives the test configuration a public listener as a real install
// has: IMAPS, submissions, CalDAV and CardDAV over HTTPS, with cert for TLS (nil for none).
func publicListener(t *testing.T, cert *tls.Certificate, caldav bool) {
	t.Helper()
	listeners := mox.Conf.Static.Listeners
	t.Cleanup(func() { mox.Conf.Static.Listeners = listeners })
	l := config.Listener{IPs: []string{"127.0.0.1"}}
	l.IMAPS.Enabled = true
	l.Submissions.Enabled = true
	l.CalDAVHTTPS.Enabled = caldav
	l.CardDAVHTTPS.Enabled = caldav
	l.TLS = &config.TLS{Config: &tls.Config{}}
	if cert != nil {
		l.TLS.Config.Certificates = []tls.Certificate{*cert}
	}
	mox.Conf.Static.Listeners = map[string]config.Listener{"public": l}
}

// acmeListener gives the test configuration a public listener whose certificates
// come from ACME, with cert in its cache for the mail host (nil for none).
func acmeListener(t *testing.T, cert *tls.Certificate) {
	t.Helper()
	listeners, acme := mox.Conf.Static.Listeners, mox.Conf.Static.ACME
	t.Cleanup(func() { mox.Conf.Static.Listeners, mox.Conf.Static.ACME = listeners, acme })
	m := &autotls.Manager{Manager: &autocert.Manager{Cache: autocert.DirCache(t.TempDir())}}
	if cert != nil {
		keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		tcheck(t, err, "marshal key")
		data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		for _, der := range cert.Certificate {
			data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		tcheck(t, m.Manager.Cache.Put(ctxbg, "mail.example.org", data), "cache put")
	}
	mox.Conf.Static.ACME = map[string]config.ACME{"test": {Manager: m}}
	l := config.Listener{IPs: []string{"127.0.0.1"}}
	l.IMAPS.Enabled = true
	l.Submissions.Enabled = true
	l.CalDAVHTTPS.Enabled = true
	// As a real ACME listener, its TLS config fetches certificates during handshakes,
	// which needs a connection: the profile must never go that way.
	l.TLS = &config.TLS{ACME: "test", Config: &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		panic("certificate fetched outside a handshake")
	}}}
	mox.Conf.Static.Listeners = map[string]config.Listener{"public": l}
}

func TestBuildProfile(t *testing.T) {
	defer setup(t)()
	publicListener(t, nil, true)

	addr := mustParseAddress(t, "alice@example.org")
	srv, err := servers(addr, "alice")
	tcheck(t, err, "servers")
	p := deviceProfile{Address: "alice@example.org", FullName: "Alice <A&B>", Password: "epap_secret", ID: 7, Mail: true, Calendar: true}
	plist, err := buildProfile(p, srv, "alice")
	tcheck(t, err, "build")
	s := string(plist)
	for _, want := range []string{
		"<key>EmailAccountDescription</key>\n<string>alice@example.org</string>",
		"<key>CalDAVAccountDescription</key>\n<string>alice@example.org</string>",
		"<key>IncomingMailServerHostName</key>\n<string>mail.example.org</string>",
		"<key>IncomingMailServerPortNumber</key>\n<integer>993</integer>",
		"<key>OutgoingMailServerPortNumber</key>\n<integer>465</integer>",
		"<key>IncomingMailServerUseSSL</key>\n<true/>",
		"<key>IncomingPassword</key>\n<string>epap_secret</string>",
		"<key>OutgoingPassword</key>\n<string>epap_secret</string>",
		"<key>EmailAccountName</key>\n<string>Alice &lt;A&amp;B&gt;</string>",
		"<key>CalDAVPrincipalURL</key>\n<string>/dav/cal/alice/</string>",
		"<key>CalDAVPassword</key>\n<string>epap_secret</string>",
		"<key>CardDAVPrincipalURL</key>\n<string>/dav/card/alice/</string>",
		"<key>CardDAVPassword</key>\n<string>epap_secret</string>",
		"<key>PayloadType</key>\n<string>com.apple.carddav.account</string>",
		"<key>PayloadIdentifier</key>\n<string>org.example.eigenpost.device.7</string>",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("profile lacks %q:\n%s", want, s)
		}
	}

	// A description names the account on the device, the address stays the user name.
	named := p
	named.Description = "Hallo & Co"
	named.FullName = ""
	plist, err = buildProfile(named, srv, "alice")
	tcheck(t, err, "build named")
	for _, want := range []string{
		"<key>EmailAccountDescription</key>\n<string>Hallo &amp; Co</string>",
		"<key>CalDAVAccountDescription</key>\n<string>Hallo &amp; Co</string>",
		"<key>CalDAVUsername</key>\n<string>alice@example.org</string>",
	} {
		if !strings.Contains(string(plist), want) {
			t.Fatalf("named profile lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(string(plist), "EmailAccountName") {
		t.Fatalf("profile names nobody as its person")
	}

	// Each scope sets up only its part.
	p.Calendar = false
	plist, err = buildProfile(p, srv, "alice")
	tcheck(t, err, "build mail")
	if strings.Contains(string(plist), "caldav") {
		t.Fatalf("mail profile sets up calendars")
	}
	p.Mail, p.Calendar = false, true
	plist, err = buildProfile(p, srv, "alice")
	tcheck(t, err, "build calendar")
	if strings.Contains(string(plist), "com.apple.mail.managed") {
		t.Fatalf("calendar profile sets up mail")
	}

	// Another device's profile is its own.
	other := p
	other.ID = 8
	plist8, err := buildProfile(other, srv, "alice")
	tcheck(t, err, "build other")
	if bytes.Equal(plist, plist8) {
		t.Fatalf("two devices got the same profile")
	}
}

// A listener for local services, sorting before the public one and with a port of its
// own for calendars, isn't where devices are sent.
func TestProfileServersPublic(t *testing.T) {
	defer setup(t)()
	publicListener(t, nil, true)
	internal := config.Listener{IPs: []string{"127.0.0.1"}}
	internal.CalDAVHTTPS.Enabled = true
	internal.CalDAVHTTPS.Port = 1443
	mox.Conf.Static.Listeners["internal"] = internal

	addr := mustParseAddress(t, "alice@example.org")
	srv, err := servers(addr, "alice")
	tcheck(t, err, "servers")
	if got := srv.CalDAV.String(); got != "https://mail.example.org/dav/cal/" {
		t.Fatalf("calendars at %q", got)
	}
	p := deviceProfile{Address: "alice@example.org", Password: "epap_secret", ID: 7, Calendar: true}
	plist, err := buildProfile(p, srv, "alice")
	tcheck(t, err, "build")
	if !strings.Contains(string(plist), "<key>CalDAVPort</key>\n<integer>443</integer>") {
		t.Fatalf("calendars not on the public port:\n%s", plist)
	}
}

func TestAppPasswordProfileEndpoint(t *testing.T) {
	defer setup(t)()
	_, leaf := testChain(t, "mail.example.org", ecdsaKey)

	srv := httptest.NewServer(Handler(false))
	defer srv.Close()
	_, alice, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")

	post := func(kv ...string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"access_token": {alice}}
		for i := 0; i+1 < len(kv); i += 2 {
			form.Set(kv[i], kv[i+1])
		}
		req, err := http.NewRequest("POST", srv.URL+"/identity/app-passwords/profile", strings.NewReader(form.Encode()))
		tcheck(t, err, "request")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("webmail", testSecret)
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		defer resp.Body.Close()
		var m map[string]any
		decodeJSON(t, resp, &m)
		return resp.StatusCode, m
	}
	count := func() int {
		t.Helper()
		l, err := store.AppPasswords(ctxbg, "alice")
		tcheck(t, err, "list")
		return len(l)
	}

	// Signed with the listener's certificate for the mail host.
	publicListener(t, &leaf, true)
	status, m := post("name", "iPhone", "scope", "both", "fullName", "Alice")
	if status != http.StatusCreated || m["signed"] != true || m["name"] != "iPhone" || m["password"] != nil {
		t.Fatalf("profile: %d %v", status, m)
	}
	der, err := base64.StdEncoding.DecodeString(m["profile"].(string))
	tcheck(t, err, "decode profile")
	if !bytes.Contains(der, []byte("<?xml")) || !bytes.Contains(der, []byte("epap_")) {
		t.Fatalf("signed profile doesn't enclose the plist with its password")
	}
	if count() != 1 {
		t.Fatalf("app passwords %d, want 1", count())
	}

	// The same name again, as create.
	if status, m := post("name", "iPhone", "scope", "both"); status != http.StatusConflict || m["error"] != "exists" {
		t.Fatalf("again: %d %v", status, m)
	}
	// A bad description makes nothing.
	for _, d := range []string{strings.Repeat("x", 257), "a\nb"} {
		if status, m := post("name", "Mac", "scope", "both", "description", d); status != http.StatusBadRequest || m["error"] != "invalid_request" {
			t.Fatalf("bad description: %d %v", status, m)
		}
	}
	// A bad scope makes nothing.
	if status, m := post("name", "Mac", "scope", "all"); status != http.StatusBadRequest || m["error"] != "invalid_request" {
		t.Fatalf("bad scope: %d %v", status, m)
	}

	// A listener with certificates from ACME signs with the one in its cache, and
	// none in the cache means unsigned, never a request for one.
	acmeListener(t, &leaf)
	if status, m := post("name", "iPad", "scope", "both"); status != http.StatusCreated || m["signed"] != true {
		t.Fatalf("acme: %d %v", status, m)
	}
	acmeListener(t, nil)
	if status, m := post("name", "iPad 2", "scope", "both"); status != http.StatusCreated || m["signed"] != false {
		t.Fatalf("acme, nothing cached: %d %v", status, m)
	}

	// No certificate for the host: the plist itself, unsigned.
	publicListener(t, nil, true)
	status, m = post("name", "Mac", "scope", "mail")
	if status != http.StatusCreated || m["signed"] != false {
		t.Fatalf("unsigned: %d %v", status, m)
	}
	plist, err := base64.StdEncoding.DecodeString(m["profile"].(string))
	tcheck(t, err, "decode plist")
	if !bytes.HasPrefix(plist, []byte("<?xml")) {
		t.Fatalf("unsigned profile isn't the plist")
	}

	// Calendars only, where there are none: refused before anything is made.
	publicListener(t, nil, false)
	before := count()
	if status, m := post("name", "iPad", "scope", "calendar"); status != http.StatusBadRequest || m["error"] != "invalid_request" {
		t.Fatalf("calendar without caldav: %d %v", status, m)
	}
	if count() != before {
		t.Fatalf("a refused profile made an app password")
	}
}

func decodeJSON(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	tcheck(t, json.NewDecoder(resp.Body).Decode(v), "decode json")
}

func mustParseAddress(t *testing.T, s string) smtp.Address {
	t.Helper()
	a, err := smtp.ParseAddress(s)
	tcheck(t, err, "parse address")
	return a
}
