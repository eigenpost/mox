package managesieve

import (
	"bufio"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/ratelimit"
	"github.com/mjl-/mox/store"
)

// proxyHeader returns a PROXY protocol v2 header for a tcp4 connection from src,
// or a LOCAL header if src is nil.
func proxyHeader(src net.IP) string {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	if src == nil {
		return string(append(b, 0x20, 0x00, 0, 0))
	}
	b = append(b, 0x21, 0x11, 0, 12)
	b = append(b, src.To4()...)
	b = append(b, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, 50000)
	return string(binary.BigEndian.AppendUint16(b, 4190))
}

func setTrustedProxies(prefixes ...string) func() {
	saved := mox.Conf.Static.TrustedProxyPrefixes
	mox.Conf.Static.TrustedProxyPrefixes = nil
	for _, s := range prefixes {
		mox.Conf.Static.TrustedProxyPrefixes = append(mox.Conf.Static.TrustedProxyPrefixes, netip.MustParsePrefix(s))
	}
	return func() { mox.Conf.Static.TrustedProxyPrefixes = saved }
}

// startKeep is like start without setup, keeping the rate limiters as they are.
func startKeep(t *testing.T) *testconn {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tcheck(t, err, "listen")
	defer ln.Close()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	tcheck(t, err, "dial")
	serverConn, err := ln.Accept()
	tcheck(t, err, "accept")

	tc := &testconn{t: t, conn: clientConn, br: bufio.NewReader(clientConn), done: make(chan struct{})}
	go func() {
		serve("test", 1, nil, serverConn, true)
		close(tc.done)
	}()
	return tc
}

// greeting reads the greeting, returning its last line.
func (tc *testconn) greeting() string {
	tc.t.Helper()
	l := tc.response()
	return l[len(l)-1]
}

// failLogin connects with a header, expects a greeting, and fails a sign-in.
func failLogin(t *testing.T, header string) {
	t.Helper()
	tc := startKeep(t)
	defer tc.close()
	tc.write(header)
	if line := tc.greeting(); !strings.HasPrefix(line, "OK") {
		t.Fatalf("got greeting %q, expected OK", line)
	}
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", "wrong")+`"`, `NO "bad credentials"`)
}

// expectLoginAttempt waits for a failed login attempt from remoteIP to be stored.
func expectLoginAttempt(t *testing.T, remoteIP string) {
	t.Helper()
	for range 100 {
		las, err := store.LoginAttemptList(ctxbg, "", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.RemoteIP == remoteIP && la.Protocol == "managesieve" && la.Result == store.AuthBadCredentials
		}) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no failed login attempt from %s stored", remoteIP)
}

// A trusted proxy's header gives the client address for login history, LOCAL
// keeps the proxy's.
func TestProxyTrustedHeader(t *testing.T) {
	setup(t)
	defer setTrustedProxies("127.0.0.1/32")()

	failLogin(t, proxyHeader(net.ParseIP("198.51.100.7")))
	expectLoginAttempt(t, "198.51.100.7")

	failLogin(t, proxyHeader(nil))
	expectLoginAttempt(t, "127.0.0.1")
}

// A trusted proxy without a valid header is disconnected without greeting.
func TestProxyTrustedNoHeader(t *testing.T) {
	setup(t)
	defer setTrustedProxies("127.0.0.1/32")()

	for _, data := range []string{
		`AUTHENTICATE "PLAIN" "` + plain("mjl@mox.example", "wrong") + "\"\r\n",
		"PROXY TCP4 198.51.100.7 127.0.0.1 50000 4190\r\n",
	} {
		tc := start(t, nil, true)
		tc.write(data)
		err := tc.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		tcheck(t, err, "set deadline")
		if line, err := tc.br.ReadString('\n'); err == nil {
			t.Fatalf("got line %q, expected connection closed", line)
		}
		tc.close()
	}
}

// A header from a peer that isn't a trusted proxy isn't believed: the greeting
// comes without it, and the header is a bad command.
func TestProxyUntrustedHeader(t *testing.T) {
	setup(t)
	defer setTrustedProxies("192.0.2.1/32")()

	tc := start(t, nil, true)
	defer tc.close()
	if line := tc.greeting(); !strings.HasPrefix(line, "OK") {
		t.Fatalf("got greeting %q, expected OK", line)
	}
	tc.write(proxyHeader(net.ParseIP("198.51.100.7")))
	if line := tc.readLine(); !strings.HasPrefix(line, "NO") && !strings.HasPrefix(line, "BYE") {
		t.Fatalf("got %q after proxy header, expected an error", line)
	}
}

// LoopbackUnlimited exempts the proxy's own connections, but not a client
// address it passes on, even a loopback one.
func TestProxyLoopbackUnlimited(t *testing.T) {
	setup(t)
	defer setTrustedProxies("127.0.0.1/32")()
	defer func() { ratelimit.ExemptLoopback = false }()
	ratelimit.ExemptLoopback = true
	fixedAuthLimiter()

	// More failures than the limit of 10 per minute for an IP.
	for range 12 {
		failLogin(t, proxyHeader(nil))
	}

	visitor := net.ParseIP("127.0.0.2")
	for range 10 {
		failLogin(t, proxyHeader(visitor))
	}
	tc := startKeep(t)
	defer tc.close()
	tc.write(proxyHeader(visitor))
	if line := tc.readLine(); line != `BYE "too many authentication failures"` {
		t.Fatalf("got %q, expected refusal for too many auth failures", line)
	}
}

// fixedAuthLimiter replaces the failed-auth limiter with one of the same per-IP
// limit and a window without end, so a test can't straddle a minute boundary
// that resets the counts.
func fixedAuthLimiter() {
	mox.LimiterFailedAuth = &ratelimit.Limiter{WindowLimits: []ratelimit.WindowLimit{{Window: time.Duration(math.MaxInt64), Limits: [...]int64{10, 30, 90}}}}
}
