package webadmin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
)

// handedCertPEM returns a self-signed certificate and its key as PEM.
func handedCertPEM(t *testing.T, notBefore, notAfter time.Time, names ...string) (chainPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	tcheck(t, err, "generate key")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, key.Public(), key)
	tcheck(t, err, "create certificate")
	keyDER, err := x509.MarshalECPrivateKey(key)
	tcheck(t, err, "marshal key")
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestAdminCertificates(t *testing.T) {
	// A config with an ACME listener, its data in a temporary directory.
	dir := t.TempDir()
	buf, err := os.ReadFile("../testdata/webadmin/mox.conf")
	tcheck(t, err, "read config")
	conf := strings.Replace(string(buf), "\t\tIPs:\n\t\t\t- 0.0.0.0\n", "\t\tIPs:\n\t\t\t- 0.0.0.0\n\t\tTLS:\n\t\t\tACME: test\n\t\tAutoconfigHTTPS:\n\t\t\tEnabled: true\n", 1)
	conf += "ACME:\n\ttest:\n\t\tDirectoryURL: https://localhost/\n\t\tContactEmail: mox@localhost\n"
	err = os.WriteFile(filepath.Join(dir, "mox.conf"), []byte(conf), 0o600)
	tcheck(t, err, "write config")
	buf, err = os.ReadFile("../testdata/webadmin/domains.conf")
	tcheck(t, err, "read config")
	err = os.WriteFile(filepath.Join(dir, "domains.conf"), buf, 0o600)
	tcheck(t, err, "write config")
	mox.ConfigStaticPath = filepath.Join(dir, "mox.conf")
	mox.ConfigDynamicPath = filepath.Join(dir, "domains.conf")
	mox.MustLoadConfig(true, false)
	defer func() {
		mox.ConfigStaticPath = filepath.FromSlash("../testdata/webadmin/mox.conf")
		mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webadmin/domains.conf")
		mox.MustLoadConfig(true, false)
	}()

	log := mlog.New("webadmin", nil)
	available := func(name string) bool {
		t.Helper()
		ok, err := mox.Conf.Static.ACME["test"].Manager.CertAvailable(ctxbg, log, dns.Domain{ASCII: name})
		tcheck(t, err, "cert available")
		return ok
	}

	api := Admin{}
	now := time.Now()
	tcompare(t, api.Certificates(ctxbg), []HandedCertificate{})
	tcompare(t, available("mox.example"), false)

	// Refused: a key of another certificate, not valid yet, expired, a name mox
	// doesn't serve, a wildcard over none.
	chain, _ := handedCertPEM(t, now.Add(-time.Hour), now.Add(time.Hour), "mox.example")
	_, otherKey := handedCertPEM(t, now.Add(-time.Hour), now.Add(time.Hour), "mox.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, chain, otherKey) })
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, "", "") })
	c, k := handedCertPEM(t, now.Add(time.Hour), now.Add(2*time.Hour), "mox.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, c, k) })
	c, k = handedCertPEM(t, now.Add(-2*time.Hour), now.Add(-time.Hour), "mox.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, c, k) })
	c, k = handedCertPEM(t, now.Add(-time.Hour), now.Add(time.Hour), "mox.example", "other.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, c, k) })
	c, k = handedCertPEM(t, now.Add(-time.Hour), now.Add(time.Hour), "*.autoconfig.mox.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, c, k) })
	tcompare(t, available("mox.example"), false)
	tcompare(t, api.Certificates(ctxbg), []HandedCertificate{})

	// Add: an exact name, and a wildcard over a served name.
	notAfter := now.Add(time.Hour).Truncate(time.Second).UTC()
	c, k = handedCertPEM(t, now.Add(-time.Hour), notAfter, "mox.example", "*.mox.example")
	api.CertificateAdd(ctxbg, c, k)
	tcompare(t, api.Certificates(ctxbg), []HandedCertificate{{[]string{"mox.example", "*.mox.example"}, notAfter}})
	tcompare(t, available("mox.example"), true)
	tcompare(t, available("autoconfig.mox.example"), true)
	fi, err := os.Stat(filepath.Join(dir, "data/handed-certs/mox.example.pem"))
	tcheck(t, err, "stat certificate file")
	tcompare(t, fi.Mode().Perm(), os.FileMode(0o600))

	// Replace: same first name.
	notAfter2 := now.Add(2 * time.Hour).Truncate(time.Second).UTC()
	c, k = handedCertPEM(t, now.Add(-time.Hour), notAfter2, "mox.example")
	api.CertificateAdd(ctxbg, c, k)
	tcompare(t, api.Certificates(ctxbg), []HandedCertificate{{[]string{"mox.example"}, notAfter2}})
	tcompare(t, available("autoconfig.mox.example"), false)

	// A second one.
	c, k = handedCertPEM(t, now.Add(-time.Hour), notAfter, "*.mox.example")
	api.CertificateAdd(ctxbg, c, k)
	tcompare(t, len(api.Certificates(ctxbg)), 2)

	// Survives a restart.
	mox.MustLoadConfig(true, false)
	tcompare(t, available("mox.example"), true)
	tcompare(t, available("autoconfig.mox.example"), true)
	tcompare(t, len(api.Certificates(ctxbg)), 2)

	// Remove, also of one that isn't there; a name that isn't one is refused.
	api.CertificateRemove(ctxbg, "*.mox.example")
	api.CertificateRemove(ctxbg, "*.mox.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateRemove(ctxbg, "../mox.example") })
	tcompare(t, api.Certificates(ctxbg), []HandedCertificate{{[]string{"mox.example"}, notAfter2}})
	tcompare(t, available("autoconfig.mox.example"), false)
	api.CertificateRemove(ctxbg, "MOX.example")
	tcompare(t, api.Certificates(ctxbg), []HandedCertificate{})
	tcompare(t, available("mox.example"), false)
}

func TestAdminCertificatesKeyCerts(t *testing.T) {
	// A listener with a static wildcard certificate, as set up by hand.
	dir := t.TempDir()
	now := time.Now()
	staticChain, staticKey := handedCertPEM(t, now.Add(-time.Hour), now.Add(time.Hour), "*.mox.example")
	err := os.WriteFile(filepath.Join(dir, "static.crt"), []byte(staticChain), 0o600)
	tcheck(t, err, "write certificate")
	err = os.WriteFile(filepath.Join(dir, "static.key"), []byte(staticKey), 0o600)
	tcheck(t, err, "write key")
	buf, err := os.ReadFile("../testdata/webadmin/mox.conf")
	tcheck(t, err, "read config")
	conf := strings.Replace(string(buf), "\t\tIPs:\n\t\t\t- 0.0.0.0\n", "\t\tIPs:\n\t\t\t- 0.0.0.0\n\t\tTLS:\n\t\t\tKeyCerts:\n\t\t\t\t-\n\t\t\t\t\tCertFile: static.crt\n\t\t\t\t\tKeyFile: static.key\n", 1)
	err = os.WriteFile(filepath.Join(dir, "mox.conf"), []byte(conf), 0o600)
	tcheck(t, err, "write config")
	buf, err = os.ReadFile("../testdata/webadmin/domains.conf")
	tcheck(t, err, "read config")
	err = os.WriteFile(filepath.Join(dir, "domains.conf"), buf, 0o600)
	tcheck(t, err, "write config")
	mox.ConfigStaticPath = filepath.Join(dir, "mox.conf")
	mox.ConfigDynamicPath = filepath.Join(dir, "domains.conf")
	// The key files are read directly, not passed in by a root process.
	mox.FilesImmediate = true
	mox.MustLoadConfig(true, false)
	defer func() {
		mox.FilesImmediate = false
		mox.ConfigStaticPath = filepath.FromSlash("../testdata/webadmin/mox.conf")
		mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webadmin/domains.conf")
		mox.MustLoadConfig(true, false)
	}()

	ltls := mox.Conf.Static.Listeners["local"].TLS
	served := func(cfg *tls.Config, name string) string {
		t.Helper()
		if cfg.GetCertificate != nil {
			c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
			tcheck(t, err, "get certificate")
			if c != nil {
				return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))
			}
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cfg.Certificates[0].Certificate[0]}))
	}
	tcompare(t, served(ltls.Config, "imap.mox.example"), staticChain)

	// Refused: a name no listener serves.
	api := Admin{}
	c, k := handedCertPEM(t, now.Add(-time.Hour), now.Add(time.Hour), "*.other.example")
	tneedErrorCode(t, "user:error", func() { api.CertificateAdd(ctxbg, c, k) })

	// The same wildcard replaces the static one, except for incoming SMTP.
	c, k = handedCertPEM(t, now.Add(-time.Hour), now.Add(2*time.Hour), "*.mox.example")
	api.CertificateAdd(ctxbg, c, k)
	tcompare(t, served(ltls.Config, "imap.mox.example"), c)
	tcompare(t, served(ltls.ConfigFallback, "imap.mox.example"), staticChain)
	tcompare(t, served(ltls.Config, "mox.example"), staticChain)

	api.CertificateRemove(ctxbg, "*.mox.example")
	tcompare(t, served(ltls.Config, "imap.mox.example"), staticChain)
}
