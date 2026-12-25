package smtpserver

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/ratelimit"
	"github.com/mjl-/mox/store"
)

// proxyHeader returns a PROXY protocol v2 header for a tcp4 connection from src,
// or a LOCAL header if src is nil.
func proxyHeader(src net.IP) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	if src == nil {
		return append(b, 0x20, 0x00, 0, 0)
	}
	b = append(b, 0x21, 0x11, 0, 12)
	b = append(b, src.To4()...)
	b = append(b, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, 50000)
	return binary.BigEndian.AppendUint16(b, 587)
}

func setTrustedProxies(prefixes ...string) func() {
	saved := mox.Conf.Static.TrustedProxyPrefixes
	mox.Conf.Static.TrustedProxyPrefixes = nil
	for _, s := range prefixes {
		mox.Conf.Static.TrustedProxyPrefixes = append(mox.Conf.Static.TrustedProxyPrefixes, netip.MustParsePrefix(s))
	}
	return func() { mox.Conf.Static.TrustedProxyPrefixes = saved }
}

// proxyConn serves a connection from the test peer address 127.0.0.10 that
// first writes data, e.g. a proxy header. It returns the first reply line.
func (ts *testserver) proxyConn(data []byte, fn func(conn net.Conn, br *bufio.Reader, greeting string, err error)) {
	ts.t.Helper()
	ts.cid += 2
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve("test", ts.cid-2, dns.Domain{ASCII: "mox.example"}, nil, serverConn, ts.resolver, ts.submission, false, false, false, 100<<20, false, false, false, nil, 0)
	}()
	defer func() {
		clientConn.Close()
		<-done
	}()
	if len(data) > 0 {
		// Errors are for the test to notice through reads: a refused header closes the connection.
		clientConn.Write(data)
	}
	br := bufio.NewReader(clientConn)
	line, err := br.ReadString('\n')
	fn(clientConn, br, line, err)
}

// reply reads a possibly multiline reply, returning the last line.
func reply(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	for {
		line, err := br.ReadString('\n')
		tcheck(t, err, "read reply")
		if len(line) < 4 || line[3] != '-' {
			return line
		}
	}
}

// failLogin connects with header data, expects a greeting, and fails a login.
func (ts *testserver) failLogin(data []byte) {
	t := ts.t
	t.Helper()
	ts.proxyConn(data, func(conn net.Conn, br *bufio.Reader, greeting string, err error) {
		t.Helper()
		tcheck(t, err, "read greeting")
		if !strings.HasPrefix(greeting, "220 ") {
			t.Fatalf("got greeting %q, expected 220", greeting)
		}
		fmt.Fprintf(conn, "EHLO client.example\r\n")
		if line := reply(t, br); !strings.HasPrefix(line, "250 ") {
			t.Fatalf("got ehlo reply %q, expected 250", line)
		}
		fmt.Fprintf(conn, "AUTH PLAIN %s\r\n", base64.StdEncoding.EncodeToString([]byte("\x00mjl@mox.example\x00badpass")))
		if line := reply(t, br); !strings.HasPrefix(line, "535 ") {
			t.Fatalf("got auth reply %q, expected 535", line)
		}
	})
}

// expectLoginAttempt waits for a failed login attempt from remoteIP to be stored.
func expectLoginAttempt(t *testing.T, remoteIP string) {
	t.Helper()
	for range 100 {
		las, err := store.LoginAttemptList(ctxbg, "", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.RemoteIP == remoteIP && la.Protocol == "submission" && la.Result == store.AuthBadCredentials
		}) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no failed login attempt from %s stored", remoteIP)
}

// A trusted proxy's header gives the client address for login history on
// submission, LOCAL keeps the proxy's.
func TestProxyTrustedHeader(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	defer setTrustedProxies("127.0.0.10/32")()
	ts.submission = true

	ts.failLogin(proxyHeader(net.ParseIP("198.51.100.7")))
	expectLoginAttempt(t, "198.51.100.7")

	ts.failLogin(proxyHeader(nil))
	expectLoginAttempt(t, "127.0.0.10")
}

// A trusted proxy without a valid header is disconnected without greeting.
func TestProxyTrustedNoHeader(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	defer setTrustedProxies("127.0.0.10/32")()
	ts.submission = true

	for _, data := range []string{"EHLO client.example\r\n", "PROXY TCP4 198.51.100.7 127.0.0.1 50000 587\r\n"} {
		ts.proxyConn([]byte(data), func(conn net.Conn, br *bufio.Reader, greeting string, err error) {
			if err == nil {
				t.Fatalf("got %q, expected connection closed", greeting)
			}
		})
	}
}

// SMTP delivery never reads a header, also not from a trusted proxy.
func TestProxyNotForDelivery(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	defer setTrustedProxies("127.0.0.10/32")()

	ts.proxyConn(nil, func(conn net.Conn, br *bufio.Reader, greeting string, err error) {
		tcheck(t, err, "read greeting")
		if !strings.HasPrefix(greeting, "220 ") {
			t.Fatalf("got greeting %q, expected 220", greeting)
		}
	})
}

// A header from a peer that isn't a trusted proxy isn't believed: the greeting
// comes without it, and the header is bad protocol.
func TestProxyUntrustedHeader(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	defer setTrustedProxies("192.0.2.1/32")()
	ts.submission = true

	ts.proxyConn(nil, func(conn net.Conn, br *bufio.Reader, greeting string, err error) {
		tcheck(t, err, "read greeting")
		if !strings.HasPrefix(greeting, "220 ") {
			t.Fatalf("got greeting %q, expected 220", greeting)
		}
		go conn.Write(proxyHeader(net.ParseIP("198.51.100.7")))
		if line := reply(t, br); !strings.HasPrefix(line, "5") {
			t.Fatalf("got %q after proxy header, expected an error", line)
		}
	})
}

// LoopbackUnlimited exempts the proxy's own connections, but not a client
// address it passes on, even a loopback one.
func TestProxyLoopbackUnlimited(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	defer setTrustedProxies("127.0.0.10/32")()
	defer func() { ratelimit.ExemptLoopback = false }()
	ratelimit.ExemptLoopback = true
	fixedAuthLimiter()
	ts.submission = true

	// More failures than the limit of 10 per minute for an IP.
	for range 12 {
		ts.failLogin(proxyHeader(nil))
	}

	visitor := net.ParseIP("127.0.0.1")
	for range 10 {
		ts.failLogin(proxyHeader(visitor))
	}
	ts.proxyConn(proxyHeader(visitor), func(conn net.Conn, br *bufio.Reader, greeting string, err error) {
		tcheck(t, err, "read greeting")
		if !strings.HasPrefix(greeting, "421 ") || !strings.Contains(greeting, "too many auth failures") {
			t.Fatalf("got %q, expected refusal for too many auth failures", greeting)
		}
	})
}

// fixedAuthLimiter replaces the failed-auth limiter with one of the same per-IP
// limit and a window without end, so a test can't straddle a minute boundary
// that resets the counts.
func fixedAuthLimiter() {
	mox.LimiterFailedAuth = &ratelimit.Limiter{WindowLimits: []ratelimit.WindowLimit{{Window: time.Duration(math.MaxInt64), Limits: [...]int64{10, 30, 90}}}}
}
