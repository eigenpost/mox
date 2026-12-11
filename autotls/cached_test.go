package autotls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/mjl-/autocert"

	"github.com/mjl-/mox/dns"
)

func TestCachedCertificate(t *testing.T) {
	ctx := context.Background()
	m := &Manager{Manager: &autocert.Manager{Cache: autocert.DirCache(t.TempDir())}}
	host := dns.Domain{ASCII: "mail.example.org"}

	if c, err := m.CachedCertificate(ctx, host); err != nil || c != nil {
		t.Fatalf("nothing cached: %v %v", c, err)
	}

	store := func(notAfter time.Time) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: host.ASCII},
			DNSNames:     []string{host.ASCII},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     notAfter,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		// As autocert stores it: key, leaf, then the rest of the chain.
		data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		if err := m.Manager.Cache.Put(ctx, host.ASCII, data); err != nil {
			t.Fatal(err)
		}
	}

	store(time.Now().Add(time.Hour))
	c, err := m.CachedCertificate(ctx, host)
	if err != nil || c == nil || len(c.Certificate) != 2 || c.Leaf == nil {
		t.Fatalf("cached: %v %v", c, err)
	}
	digest := sha256.Sum256([]byte("x"))
	if _, err := c.PrivateKey.(*ecdsa.PrivateKey).Sign(rand.Reader, digest[:], nil); err != nil {
		t.Fatalf("key doesn't sign: %v", err)
	}

	store(time.Now().Add(-time.Minute))
	if c, err := m.CachedCertificate(ctx, host); err != nil || c != nil {
		t.Fatalf("expired: %v %v", c, err)
	}
}
