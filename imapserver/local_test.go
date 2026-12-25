package imapserver

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

// A program on this machine, such as a webmail, signs in with tokens and app
// passwords without TLS on a listener that allows it, also for a client elsewhere.
func TestLocalSecrets(t *testing.T) {
	tc := startArgs(t, false, true, true, true, true, "mjl")
	defer tc.close()
	_, access := identitySetup(t, "mjl", "mjl@mox.example")
	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")

	// try signs in over a TCP connection on loopback, returning the capabilities and result.
	try := func(allowed bool, header []byte, command string) (caps, result string) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		tcheck(t, err, "listen")
		defer ln.Close()
		conn, err := net.Dial("tcp", ln.Addr().String())
		tcheck(t, err, "dial")
		serverConn, err := ln.Accept()
		tcheck(t, err, "accept")
		connCounter++
		cid := connCounter
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve("test", cid, nil, serverConn, false, false, allowed, false, "")
		}()
		defer func() {
			conn.Close()
			<-done
		}()
		_, err = conn.Write(header)
		tcheck(t, err, "write header")
		br := bufio.NewReader(conn)
		caps, err = br.ReadString('\n')
		tcheck(t, err, "read greeting")
		_, err = fmt.Fprintf(conn, "a1 %s\r\n", command)
		tcheck(t, err, "write command")
		result, err = br.ReadString('\n')
		tcheck(t, err, "read result")
		return caps, result
	}

	commands := []string{
		"authenticate xoauth2 " + xoauth2("mjl@mox.example", access),
		"authenticate oauthbearer " + oauthbearer("mjl@mox.example", access),
		"authenticate plain " + plainAuth("mjl@mox.example", app),
		"login mjl@mox.example " + app,
	}
	for _, command := range commands {
		if caps, result := try(true, nil, command); !strings.Contains(caps, "AUTH=XOAUTH2") || !strings.HasPrefix(result, "a1 OK") {
			t.Errorf("local: %q: got %q after %q", command, result, caps)
		}
		if caps, result := try(false, nil, command); strings.Contains(caps, "AUTH=XOAUTH2") || strings.HasPrefix(result, "a1 OK") {
			t.Errorf("local, tls required: %q: got %q after %q", command, result, caps)
		}
	}

	defer setTrustedProxies("127.0.0.1/32")()
	if _, result := try(true, proxyHeader(net.ParseIP("192.0.2.9")), commands[0]); !strings.HasPrefix(result, "a1 OK") {
		t.Errorf("local proxy for a client elsewhere: got %q", result)
	}
}

// addrConn is a connection with other addresses.
type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func TestLocalConn(t *testing.T) {
	for _, tc := range []struct {
		local, remote string
		exp           bool
	}{
		{"127.0.0.1", "127.0.0.1", true},
		{"::1", "::1", true},
		{"127.0.0.1", "192.0.2.1", false},
		{"192.0.2.1", "127.0.0.1", false},
		{"192.0.2.1", "192.0.2.1", false},
	} {
		c := addrConn{nil, &net.TCPAddr{IP: net.ParseIP(tc.local)}, &net.TCPAddr{IP: net.ParseIP(tc.remote)}}
		if got := mox.LocalConn(c); got != tc.exp {
			t.Errorf("local %s, remote %s: got %v", tc.local, tc.remote, got)
		}
	}
	p0, p1 := net.Pipe()
	defer p0.Close()
	defer p1.Close()
	if mox.LocalConn(p0) {
		t.Errorf("a connection that isn't tcp is local")
	}
}
