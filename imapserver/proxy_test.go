package imapserver

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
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
func proxyHeader(src net.IP) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	if src == nil {
		return append(b, 0x20, 0x00, 0, 0)
	}
	b = append(b, 0x21, 0x11, 0, 12)
	b = append(b, src.To4()...)
	b = append(b, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, 50000)
	return binary.BigEndian.AppendUint16(b, 143)
}

// proxyConn starts serving a connection from the test peer address 127.0.0.10,
// which first writes data, e.g. a proxy header.
func proxyConn(t *testing.T, data []byte) (net.Conn, *bufio.Reader, chan struct{}) {
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	connCounter++
	cid := connCounter
	go func() {
		defer close(done)
		serve("test", cid, nil, serverConn, false, false, true, false, "")
	}()
	if len(data) > 0 {
		// Errors are for the test to notice through reads: a refused header closes the connection.
		clientConn.Write(data)
	}
	return clientConn, bufio.NewReader(clientConn), done
}

// failLogin connects with header data, expects a greeting, and fails a login.
func failLogin(t *testing.T, data []byte) {
	t.Helper()
	conn, br, done := proxyConn(t, data)
	defer func() {
		conn.Close()
		<-done
	}()
	line, err := br.ReadString('\n')
	tcheck(t, err, "read greeting")
	if !strings.HasPrefix(line, "* OK") {
		t.Fatalf("got greeting %q, expected OK", line)
	}
	_, err = fmt.Fprintf(conn, "a1 login mjl@mox.example badpass\r\n")
	tcheck(t, err, "write login")
	line, err = br.ReadString('\n')
	tcheck(t, err, "read login result")
	if !strings.HasPrefix(line, "a1 NO") {
		t.Fatalf("got login result %q, expected NO", line)
	}
}

// expectLoginAttempt waits for a failed login attempt from remoteIP to be stored.
func expectLoginAttempt(t *testing.T, remoteIP string) {
	t.Helper()
	for range 100 {
		las, err := store.LoginAttemptList(context.Background(), "", 0)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool {
			return la.RemoteIP == remoteIP && la.Result == store.AuthBadCredentials
		}) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no failed login attempt from %s stored", remoteIP)
}

func setTrustedProxies(prefixes ...string) func() {
	saved := mox.Conf.Static.TrustedProxyPrefixes
	mox.Conf.Static.TrustedProxyPrefixes = nil
	for _, s := range prefixes {
		mox.Conf.Static.TrustedProxyPrefixes = append(mox.Conf.Static.TrustedProxyPrefixes, netip.MustParsePrefix(s))
	}
	return func() { mox.Conf.Static.TrustedProxyPrefixes = saved }
}

// A trusted proxy's header gives the client address for login history.
func TestProxyTrustedHeader(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	defer setTrustedProxies("127.0.0.10/32")()

	failLogin(t, proxyHeader(net.ParseIP("198.51.100.7")))
	expectLoginAttempt(t, "198.51.100.7")

	// LOCAL keeps the proxy's own address.
	failLogin(t, proxyHeader(nil))
	expectLoginAttempt(t, "127.0.0.10")
}

// A trusted proxy that doesn't send a valid header is disconnected without
// greeting.
func TestProxyTrustedNoHeader(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	defer setTrustedProxies("127.0.0.10/32")()

	for _, data := range [][]byte{
		[]byte("a1 login mjl@mox.example badpass\r\n"),
		[]byte("PROXY TCP4 198.51.100.7 127.0.0.1 50000 143\r\n"),
	} {
		conn, br, done := proxyConn(t, data)
		line, err := br.ReadString('\n')
		if err == nil {
			t.Fatalf("got line %q, expected connection closed", line)
		}
		conn.Close()
		<-done
	}
}

// A header from a peer that isn't a trusted proxy isn't believed: the server
// greets without waiting for it, and the header is bad protocol.
func TestProxyUntrustedHeader(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	defer setTrustedProxies("192.0.2.1/32")()

	conn, br, done := proxyConn(t, nil)
	defer func() {
		conn.Close()
		<-done
	}()
	line, err := br.ReadString('\n')
	tcheck(t, err, "read greeting")
	if !strings.HasPrefix(line, "* OK") {
		t.Fatalf("got greeting %q, expected OK", line)
	}
	go conn.Write(proxyHeader(net.ParseIP("198.51.100.7")))
	line, err = br.ReadString('\n')
	tcheck(t, err, "read response to proxy header")
	if !strings.HasPrefix(line, "* BYE") && !strings.Contains(line, " BAD") {
		t.Fatalf("got %q after proxy header, expected protocol error", line)
	}
}

// LoopbackUnlimited exempts the proxy's own connections, but not a client
// address it passes on, even a loopback one.
func TestProxyLoopbackUnlimited(t *testing.T) {
	// Reset last: tc's connection reads it until it is closed.
	defer func() { ratelimit.ExemptLoopback = false }()
	tc := start(t, false)
	defer tc.close()
	defer setTrustedProxies("127.0.0.10/32")()
	ratelimit.ExemptLoopback = true
	fixedAuthLimiter()

	// More failures than the limit of 10 per minute for an IP.
	for range 12 {
		failLogin(t, proxyHeader(nil))
	}

	visitor := net.ParseIP("127.0.0.1")
	for range 10 {
		failLogin(t, proxyHeader(visitor))
	}
	conn, br, done := proxyConn(t, proxyHeader(visitor))
	defer func() {
		conn.Close()
		<-done
	}()
	line, err := br.ReadString('\n')
	tcheck(t, err, "read greeting")
	if !strings.HasPrefix(line, "* BYE too many auth failures") {
		t.Fatalf("got %q, expected refusal for too many auth failures", line)
	}
}

// fixedAuthLimiter replaces the failed-auth limiter with one of the same per-IP
// limit and a window without end, so a test can't straddle a minute boundary
// that resets the counts.
func fixedAuthLimiter() {
	mox.LimiterFailedAuth = &ratelimit.Limiter{WindowLimits: []ratelimit.WindowLimit{{Window: time.Duration(math.MaxInt64), Limits: [...]int64{10, 30, 90}}}}
}
