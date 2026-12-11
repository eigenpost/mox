package caldavsrv

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/ratelimit"
	"github.com/mjl-/mox/store"
)

// X-Forwarded-For is believed from a trusted proxy only, and the address it
// gives is limited like any client's.
func TestTrustedProxy(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/caldavsrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/caldavsrv/mox.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	defer func() {
		tcheck(t, store.Close(), "store close")
	}()
	defer store.Switchboard()()

	log := mlog.New("caldavsrv", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	tcheck(t, acc.SetPassword(log, "test1234"), "set password")
	tcheck(t, acc.Close(), "close account")

	saved := mox.Conf.Static.TrustedProxyPrefixes
	defer func() { mox.Conf.Static.TrustedProxyPrefixes = saved }()
	trust := func(prefix string) {
		mox.Conf.Static.TrustedProxyPrefixes = []netip.Prefix{netip.MustParsePrefix(prefix)}
	}

	mux := http.NewServeMux()
	mux.Handle("/dav/cal/", NewServer("/dav/cal/", false))
	mux.Handle("/fwd/cal/", NewServer("/fwd/cal/", true))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// do makes a request with a wrong password, returning the status.
	do := func(path, xff string) int {
		t.Helper()
		req, err := http.NewRequest("PROPFIND", srv.URL+path, nil)
		tcheck(t, err, "request")
		req.SetBasicAuth("mjl@mox.example", "wrong")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		resp.Body.Close()
		return resp.StatusCode
	}
	expectLoginAttempt := func(remoteIP string) {
		t.Helper()
		for range 100 {
			las, err := store.LoginAttemptList(ctxbg, "", 0)
			tcheck(t, err, "list login attempts")
			if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
				return la.RemoteIP == remoteIP && la.Protocol == "caldav"
			}) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no login attempt from %s stored", remoteIP)
	}

	// From a trusted proxy, the first X-Forwarded-For address is the client.
	trust("127.0.0.1/32")
	if status := do("/dav/cal/", "198.51.100.7, 192.0.2.9"); status != http.StatusUnauthorized {
		t.Fatalf("trusted proxy: status %d, expected 401", status)
	}
	expectLoginAttempt("198.51.100.7")
	if status := do("/dav/cal/", "bogus"); status != http.StatusBadRequest {
		t.Fatalf("trusted proxy with bad header: status %d, expected 400", status)
	}

	// From an untrusted peer, the header is ignored: the address stays the peer's.
	trust("192.0.2.1/32")
	if status := do("/dav/cal/", "198.51.100.8"); status != http.StatusUnauthorized {
		t.Fatalf("untrusted peer: status %d, expected 401", status)
	}
	expectLoginAttempt("127.0.0.1")
	fixedAuthLimiter()
	for range 10 {
		do("/dav/cal/", "198.51.100.8")
	}
	if status := do("/dav/cal/", "198.51.100.9"); status != http.StatusTooManyRequests {
		t.Fatalf("untrusted peer: header changed the rate-limited address, status %d", status)
	}

	// A handler for a forwarding webserver keeps believing the header from anyone.
	fixedAuthLimiter()
	for range 10 {
		do("/fwd/cal/", "198.51.100.10")
	}
	if status := do("/fwd/cal/", "198.51.100.11"); status != http.StatusUnauthorized {
		t.Fatalf("forwarded handler: status %d, expected 401 for a new client address", status)
	}

	// LoopbackUnlimited exempts the proxy's own requests, but not a client address
	// it passes on, even a loopback one.
	defer func() { ratelimit.ExemptLoopback = false }()
	ratelimit.ExemptLoopback = true
	trust("127.0.0.1/32")
	fixedAuthLimiter()
	for i := range 12 {
		if status := do("/dav/cal/", ""); status != http.StatusUnauthorized {
			t.Fatalf("proxy's own request %d: status %d, expected 401", i, status)
		}
	}
	for range 10 {
		do("/dav/cal/", "127.0.0.2")
	}
	if status := do("/dav/cal/", "127.0.0.2"); status != http.StatusTooManyRequests {
		t.Fatalf("loopback client through proxy: status %d, expected 429", status)
	}
}

// fixedAuthLimiter replaces the failed-auth limiter with one of the same per-IP
// limit and a window without end, so a test can't straddle a minute boundary
// that resets the counts.
func fixedAuthLimiter() {
	mox.LimiterFailedAuth = &ratelimit.Limiter{WindowLimits: []ratelimit.WindowLimit{{Window: time.Duration(math.MaxInt64), Limits: [...]int64{10, 30, 90}}}}
}
