package http

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mox-"
)

// A listener with static KeyCerts must offer HTTP/2, not only HTTP/1.1.
func TestListenHTTP2KeyCerts(t *testing.T) {
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/web/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	mox.FilesImmediate = true
	defer func() { mox.FilesImmediate = false }()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tcheck(t, err, "key")
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"mox.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	tcheck(t, err, "certificate")
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	l := config.Listener{IPs: []string{"127.0.0.1"}, TLS: &config.TLS{Config: &tls.Config{Certificates: []tls.Certificate{cert}}}}
	l.WebserverHTTPS.Enabled = true
	l.WebserverHTTPS.Port = 18443
	srv := portServes("http2", l)[18443]
	listen1("127.0.0.1", 18443, srv.TLSConfig, "http2", srv.Kinds, srv, srv.NextProto)
	serve := servers[len(servers)-1]
	servers = servers[:len(servers)-1]
	go serve()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: "mox.example"},
		ForceAttemptHTTP2: true,
	}}
	var resp *http.Response
	for i := 0; i < 50; i++ {
		resp, err = client.Get("https://127.0.0.1:18443/")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	tcheck(t, err, "get")
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("got %s, want HTTP/2", resp.Proto)
	}
}
