package smtpserver

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/store"
)

// A program on this machine, such as a webmail, signs in with tokens and app
// passwords without TLS on a submission listener that allows it.
func TestLocalSecrets(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	_, access := identitySetup(t, "mjl", "mjl@mox.example")
	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")

	// try signs in over a TCP connection on loopback, returning the reply.
	try := func(requireTLS bool, command string) string {
		t.Helper()
		ts.cid += 2
		cid := ts.cid
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		tcheck(t, err, "listen")
		defer ln.Close()
		conn, err := net.Dial("tcp", ln.Addr().String())
		tcheck(t, err, "dial")
		serverConn, err := ln.Accept()
		tcheck(t, err, "accept")
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve("test", cid, dns.Domain{ASCII: "mox.example"}, nil, serverConn, ts.resolver, true, false, false, false, 100<<20, requireTLS, false, false, nil, 0)
		}()
		defer func() {
			conn.Close()
			<-done
		}()
		br := bufio.NewReader(conn)
		reply(t, br)
		fmt.Fprintf(conn, "EHLO client.example\r\n")
		reply(t, br)
		fmt.Fprintf(conn, "%s\r\n", command)
		return reply(t, br)
	}

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, command := range []string{
		"AUTH XOAUTH2 " + b64("user=mjl@mox.example\x01auth=Bearer "+access+"\x01\x01"),
		"AUTH OAUTHBEARER " + b64("n,a=mjl@mox.example,\x01auth=Bearer "+access+"\x01\x01"),
		"AUTH PLAIN " + b64("\x00mjl@mox.example\x00"+app),
	} {
		if line := try(false, command); !strings.HasPrefix(line, "235 ") {
			t.Errorf("local: %q: got %q", command, line)
		}
		if line := try(true, command); !strings.HasPrefix(line, "538 ") {
			t.Errorf("local, tls required: %q: got %q", command, line)
		}
	}
}
