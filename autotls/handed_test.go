package autotls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/mjl-/autocert"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mlog"
)

// makeCert returns a self-signed certificate for names, valid until notAfter.
func makeCert(t *testing.T, notAfter time.Time, names ...string) (*tls.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, key
}

// served does a TLS handshake with config for name and returns the first name of
// the certificate served, or "" when the handshake fails.
func served(t *testing.T, config *tls.Config, name string) string {
	t.Helper()
	cconn, sconn := net.Pipe()
	defer cconn.Close()
	defer sconn.Close()
	go func() {
		tls.Server(sconn, config).Handshake()
		sconn.Close()
	}()
	client := tls.Client(cconn, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err := client.Handshake(); err != nil {
		return ""
	}
	return client.ConnectionState().PeerCertificates[0].DNSNames[0]
}

func TestHandedCertificates(t *testing.T) {
	log := mlog.New("autotls", nil)
	ctx := context.Background()
	m, err := Load(log, "test", t.TempDir(), "mox@localhost", "https://localhost/", "", nil, nil, make(chan struct{}))
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}
	host := dns.Domain{ASCII: "mail.example.org"}
	m.SetAllowedHostnames(log, dns.MockResolver{}, map[dns.Domain]struct{}{host: {}}, nil, false)

	// ACME's own certificate for the host, as autocert caches it.
	acmeCert, acmeKey := makeCert(t, time.Now().Add(90*24*time.Hour), "acme.mail.example.org", host.ASCII)
	keyDER, err := x509.MarshalECPrivateKey(acmeKey)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: acmeCert.Certificate[0]})...)
	if err := m.Manager.Cache.Put(ctx, host.ASCII, data); err != nil {
		t.Fatal(err)
	}

	regular := m.TLSConfig(host, true, false)
	smtp := m.TLSConfig(host, true, true)
	tcheck := func(config *tls.Config, name, exp string) {
		t.Helper()
		if got := served(t, config, name); got != exp {
			t.Fatalf("serving %s: got certificate %q, expected %q", name, got, exp)
		}
	}
	tavail := func(name string, exp bool) {
		t.Helper()
		if avail, err := m.CertAvailable(ctx, log, dns.Domain{ASCII: name}); err != nil || avail != exp {
			t.Fatalf("cert available for %s: got %v %v, expected %v", name, avail, err, exp)
		}
	}

	tcheck(regular, host.ASCII, "acme.mail.example.org")
	tavail("other.example.org", false)

	exact, _ := makeCert(t, time.Now().Add(time.Hour), "handed.mail.example.org", host.ASCII)
	wildcard, _ := makeCert(t, time.Now().Add(time.Hour), "*.example.org")
	expired, _ := makeCert(t, time.Now().Add(-time.Minute), "expired.example.net", "mail.example.net")
	m.SetHandedCertificates([]*tls.Certificate{exact, wildcard, expired})

	// Exact name, served before ACME.
	tcheck(regular, host.ASCII, "handed.mail.example.org")
	tcheck(regular, "MAIL.example.org.", "handed.mail.example.org")
	// Wildcard one label deep.
	tcheck(regular, "other.example.org", "*.example.org")
	tavail("other.example.org", true)
	// Two labels deep, and the bare domain, go to ACME, which doesn't know them.
	tcheck(regular, "a.b.example.org", "")
	tavail("a.b.example.org", false)
	tcheck(regular, "example.org", "")
	// Incoming SMTP keeps ACME's certificate, also for names a handed-in one covers.
	tcheck(smtp, host.ASCII, "acme.mail.example.org")
	tcheck(smtp, "other.example.org", "acme.mail.example.org")
	// Expired is skipped.
	tcheck(regular, "mail.example.net", "")
	tavail("mail.example.net", false)

	m.SetHandedCertificates(nil)
	tcheck(regular, host.ASCII, "acme.mail.example.org")
	tavail("other.example.org", false)

	// A zero Manager has none.
	if c := (&Manager{Manager: &autocert.Manager{}}).handedCertificate(host.ASCII); c != nil {
		t.Fatalf("zero manager has handed-in certificate")
	}
}
