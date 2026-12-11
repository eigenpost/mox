package mox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/mox/mlog"
)

func TestTrustedProxies(t *testing.T) {
	log := mlog.New("mox", nil)
	dir := t.TempDir()

	parse := func(proxies ...string) (*Config, []error) {
		t.Helper()
		conf := "DataDir: data\nUser: 1000\nLogLevel: info\nHostname: mox.example\nListeners:\n\tlocal:\n\t\tIPs:\n\t\t\t- 127.0.0.1\nPostmaster:\n\tAccount: mjl\n\tMailbox: postmaster\n"
		if len(proxies) > 0 {
			conf += "TrustedProxies:\n"
			for _, p := range proxies {
				conf += "\t- " + p + "\n"
			}
		}
		p := filepath.Join(dir, "mox.conf")
		if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "domains.conf"), []byte("Domains:\n\tmox.example: nil\nAccounts:\n\tmjl:\n\t\tDomain: mox.example\n\t\tDestinations:\n\t\t\tmjl@mox.example: nil\n"), 0o600); err != nil {
			t.Fatalf("write domains config: %v", err)
		}
		return ParseConfig(context.Background(), log, p, true, false, false)
	}

	for _, bad := range []string{"localhost", "127.0.0.1/33", "10.0.0.0/x", "fe80::1%eth0"} {
		_, errs := parse(bad)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), "trusted proxy") {
			t.Fatalf("trusted proxy %q: got errors %v, expected a trusted proxy error", bad, errs)
		}
	}

	c, errs := parse("127.0.0.1", "10.1.2.3/8", "2001:db8::/32", "::ffff:192.0.2.1")
	if len(errs) > 0 {
		t.Fatalf("parse config: %v", errs)
	}
	saved := Conf.Static.TrustedProxyPrefixes
	defer func() { Conf.Static.TrustedProxyPrefixes = saved }()
	Conf.Static.TrustedProxyPrefixes = c.Static.TrustedProxyPrefixes

	for ip, exp := range map[string]bool{
		"127.0.0.1":       true,
		"127.0.0.2":       false,
		"10.200.0.1":      true,
		"::ffff:10.0.0.1": true,
		"2001:db8:1::1":   true,
		"2001:db9::1":     false,
		"192.0.2.1":       true,
		"198.51.100.1":    false,
		"::1":             false,
	} {
		if got := TrustedProxy(net.ParseIP(ip)); got != exp {
			t.Fatalf("trusted proxy %s: got %v, expected %v", ip, got, exp)
		}
	}
	if TrustedProxy(nil) {
		t.Fatalf("nil ip is trusted")
	}
}
