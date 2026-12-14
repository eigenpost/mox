package mox

import (
	"crypto/tls"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/mjl-/mox/autotls"
	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
)

// HandedCertsDir returns the directory with the certificates handed in through
// the admin API, one file per certificate, named after its first name, with the
// chain and the private key.
func HandedCertsDir() string {
	return DataDirPath("handed-certs")
}

// ReadHandedCerts reads the handed-in certificates in dir. A file that can't be
// used is logged and left out, so it never keeps mox from starting.
func ReadHandedCerts(log mlog.Log, dir string) []*tls.Certificate {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Errorx("reading handed-in certificates", err, slog.String("dir", dir))
		}
		return nil
	}
	var certs []*tls.Certificate
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		buf, err := os.ReadFile(p)
		if err != nil {
			log.Errorx("reading handed-in certificate", err, slog.String("path", p))
			continue
		}
		// One file holds both: X509KeyPair skips the blocks of the other kind.
		cert, err := tls.X509KeyPair(buf, buf)
		if err != nil {
			log.Errorx("parsing handed-in certificate", err, slog.String("path", p))
			continue
		}
		certs = append(certs, &cert)
	}
	return certs
}

// keyCertsHanded holds the handed-in certificates for listeners with static
// KeyCerts, served before those for the names they cover, except to incoming SMTP.
var keyCertsHanded autotls.HandedCerts

// setHandedCerts gives certs to every ACME manager and to the KeyCerts listeners,
// replacing what they had.
func setHandedCerts(acmes map[string]config.ACME, certs []*tls.Certificate) {
	keyCertsHanded.Set(certs)
	for _, acme := range acmes {
		if acme.Manager != nil {
			acme.Manager.SetHandedCertificates(certs)
		}
	}
}

// LoadHandedCerts reads the handed-in certificates again and gives them to every
// ACME manager. It returns the certificates read.
func LoadHandedCerts(log mlog.Log) []*tls.Certificate {
	certs := ReadHandedCerts(log, HandedCertsDir())
	setHandedCerts(Conf.Static.ACME, certs)
	return certs
}
