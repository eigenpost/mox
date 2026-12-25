package managesieve

import (
	"bufio"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/scram"
	"github.com/mjl-/mox/store"
)

var ctxbg = context.Background()
var pkglog = mlog.New("managesieve", nil)

const password = "secret password"

func TestMain(m *testing.M) {
	authFailDelay = 0
	code := m.Run()
	if metrics.Panics.Load() > 0 {
		fmt.Println("unhandled panics encountered")
		os.Exit(2)
	}
	os.Exit(code)
}

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func fakeCert(t *testing.T) tls.Certificate {
	privKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)) // Fake key, don't use for real.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	buf, err := x509.CreateCertificate(cryptorand.Reader, template, template, privKey.Public(), privKey)
	tcheck(t, err, "create certificate")
	cert, err := x509.ParseCertificate(buf)
	tcheck(t, err, "parse certificate")
	return tls.Certificate{Certificate: [][]byte{buf}, PrivateKey: privKey, Leaf: cert}
}

type testconn struct {
	t      *testing.T
	conn   net.Conn
	br     *bufio.Reader
	done   chan struct{}
	closed bool
}

var initialized bool

func setup(t *testing.T) {
	limitersInit()
	if initialized {
		return
	}
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/managesieve/mox.conf")
	mox.MustLoadConfig(true, false)
	os.RemoveAll("../testdata/managesieve/data")
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	for _, name := range []string{"mjl", "system"} {
		acc, err := store.OpenAccount(pkglog, name, false)
		tcheck(t, err, "open account")
		err = acc.SetPassword(pkglog, password)
		tcheck(t, err, "set password")
		err = acc.Close()
		tcheck(t, err, "close account")
	}
	initialized = true
}

// start serves a connection, with TLS available if tlsConfig is set.
func start(t *testing.T, tlsConfig *tls.Config, noRequireSTARTTLS bool) *testconn {
	return startFrom(t, tlsConfig, noRequireSTARTTLS, nil)
}

// remoteConn is a connection from another address.
type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.remote }

// elsewhere is the address of another machine.
var elsewhere = &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}

// startFrom is start, for a connection that comes from remote if that is set.
func startFrom(t *testing.T, tlsConfig *tls.Config, noRequireSTARTTLS bool, remote net.Addr) *testconn {
	setup(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tcheck(t, err, "listen")
	defer ln.Close()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	tcheck(t, err, "dial")
	serverConn, err := ln.Accept()
	tcheck(t, err, "accept")
	if remote != nil {
		serverConn = remoteConn{serverConn, remote}
	}

	tc := &testconn{t: t, conn: clientConn, br: bufio.NewReader(clientConn), done: make(chan struct{})}
	go func() {
		serve("test", 1, tlsConfig, serverConn, noRequireSTARTTLS)
		close(tc.done)
	}()
	return tc
}

func (tc *testconn) close() {
	if !tc.closed {
		tc.conn.Close()
		tc.closed = true
	}
	<-tc.done
}

func (tc *testconn) write(s string) {
	tc.t.Helper()
	_, err := io.WriteString(tc.conn, s)
	tcheck(tc.t, err, "write")
}

// readLine reads a line, including a literal it ends with.
func (tc *testconn) readLine() string {
	tc.t.Helper()
	err := tc.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	tcheck(tc.t, err, "set deadline")
	line, err := tc.br.ReadString('\n')
	tcheck(tc.t, err, "read line")
	line = strings.TrimSuffix(line, "\r\n")
	if strings.HasSuffix(line, "}") {
		if i := strings.LastIndexByte(line, '{'); i >= 0 {
			if n, err := strconv.Atoi(line[i+1 : len(line)-1]); err == nil {
				buf := make([]byte, n)
				_, err := io.ReadFull(tc.br, buf)
				tcheck(tc.t, err, "read literal")
				rest, err := tc.br.ReadString('\n')
				tcheck(tc.t, err, "read after literal")
				line += "\r\n" + string(buf) + strings.TrimSuffix(rest, "\r\n")
			}
		}
	}
	return line
}

// response reads lines until a status response, returning all lines.
func (tc *testconn) response() []string {
	tc.t.Helper()
	var l []string
	for {
		line := tc.readLine()
		l = append(l, line)
		if strings.HasPrefix(line, "OK") || strings.HasPrefix(line, "NO") || strings.HasPrefix(line, "BYE") {
			return l
		}
	}
}

// cmd sends a command and checks the response lines exactly.
func (tc *testconn) cmd(command string, exp ...string) {
	tc.t.Helper()
	tc.write(command + "\r\n")
	tc.expect(exp...)
}

func (tc *testconn) expect(exp ...string) {
	tc.t.Helper()
	got := tc.response()
	if strings.Join(got, "\n") != strings.Join(exp, "\n") {
		tc.t.Fatalf("got:\n%s\nexpected:\n%s", strings.Join(got, "\n"), strings.Join(exp, "\n"))
	}
}

// cmdStatus sends a command and checks the last line starts with status.
func (tc *testconn) cmdStatus(command, status string) []string {
	tc.t.Helper()
	tc.write(command + "\r\n")
	l := tc.response()
	if last := l[len(l)-1]; !strings.HasPrefix(last, status) {
		tc.t.Fatalf("command %q: got %q, expected %s", command, last, status)
	}
	return l
}

func plain(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
}

func literal(s string) string {
	return fmt.Sprintf("{%d+}\r\n%s", len(s), s)
}

const sieveCaps = `"SIEVE" "fileinto reject envelope copy body variables vacation relational imap4flags date mailbox comparator-i;ascii-numeric comparator-i;unicode-casemap"`

// TestTranscript runs a session like Eigenpost's client and Thunderbird's Sieve
// editor do, checking the exact responses.
func TestTranscript(t *testing.T) {
	tc := start(t, nil, true)
	defer tc.close()

	tc.expect(
		`"IMPLEMENTATION" "mox"`,
		`"SASL" "SCRAM-SHA-256 SCRAM-SHA-1 PLAIN"`,
		sieveCaps,
		`"MAXREDIRECTS" "5"`,
		`"VERSION" "1.0"`,
		`OK "mox managesieve ready"`,
	)

	tc.cmd(`LISTSCRIPTS`, `NO "authenticate first"`)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", "wrong")+`"`, `NO "bad credentials"`)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", password)+`"`, `OK "authenticated"`)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", password)+`"`, `NO "already authenticated"`)
	tc.cmd(`CAPABILITY`,
		`"IMPLEMENTATION" "mox"`,
		`"SASL" "SCRAM-SHA-256 SCRAM-SHA-1 PLAIN"`,
		sieveCaps,
		`"MAXREDIRECTS" "5"`,
		`"OWNER" "mjl@mox.example"`,
		`"VERSION" "1.0"`,
		`OK`,
	)

	tc.cmd(`LISTSCRIPTS`, `OK`)
	script := "require [\"fileinto\", \"mailbox\"];\r\nif header :contains \"from\" \"shop@example.org\" { fileinto :create \"Shopping\"; }\r\n"
	// "imapio" is the script name Eigenpost stores on mail servers, kept from before the rename.
	tc.cmd(`HAVESPACE "imapio" `+strconv.Itoa(len(script)), `OK`)
	tc.cmd(`PUTSCRIPT "imapio" `+literal(script), `OK`)
	tc.cmd(`LISTSCRIPTS`, `"imapio"`, `OK`)
	tc.cmd(`SETACTIVE "imapio"`, `OK`)
	tc.cmd(`LISTSCRIPTS`, `"imapio" ACTIVE`, `OK`)
	tc.cmd(`GETSCRIPT "imapio"`, fmt.Sprintf("{%d}\r\n%s", len(script), script), `OK`)

	// Quoted script, and replacing a script keeps it active.
	tc.cmd(`PUTSCRIPT "imapio" "keep;"`, `OK`)
	tc.cmd(`GETSCRIPT "imapio"`, "{5}\r\nkeep;", `OK`)
	tc.cmd(`LISTSCRIPTS`, `"imapio" ACTIVE`, `OK`)

	// Errors in scripts, with line numbers.
	tc.cmd(`CHECKSCRIPT "keep;"`, `OK`)
	tc.cmd(`CHECKSCRIPT `+literal("keep;\r\nfileinto \"x\";\r\n"), `NO "line 2: fileinto needs require \"fileinto\""`)
	tc.cmd(`PUTSCRIPT "bad" "bogus;"`, `NO "line 1: unknown command \"bogus\""`)
	tc.cmd(`GETSCRIPT "bad"`, `NO (NONEXISTENT) "no such script"`)

	// Limits.
	tc.cmd(`HAVESPACE "big" 1000000`, fmt.Sprintf(`NO (QUOTA/MAXSIZE) "script too large, max %d bytes"`, store.SieveMaxScriptSize))
	tc.cmd(`CHECKSCRIPT `+literal(strings.Repeat("#", store.SieveMaxScriptSize+1)), fmt.Sprintf(`NO (QUOTA/MAXSIZE) "script too large, max %d bytes"`, store.SieveMaxScriptSize))

	// Rename and delete.
	tc.cmd(`PUTSCRIPT "other" "discard;"`, `OK`)
	tc.cmd(`RENAMESCRIPT "imapio" "other"`, `NO (ALREADYEXISTS) "script already exists"`)
	tc.cmd(`RENAMESCRIPT "absent" "x"`, `NO (NONEXISTENT) "no such script"`)
	tc.cmd(`RENAMESCRIPT "imapio" "filters"`, `OK`)
	tc.cmd(`LISTSCRIPTS`, `"filters" ACTIVE`, `"other"`, `OK`)
	tc.cmd(`DELETESCRIPT "filters"`, `NO (ACTIVE) "script is active"`)
	tc.cmd(`SETACTIVE "absent"`, `NO (NONEXISTENT) "no such script"`)
	tc.cmd(`SETACTIVE "other"`, `OK`)
	tc.cmd(`LISTSCRIPTS`, `"filters"`, `"other" ACTIVE`, `OK`)
	tc.cmd(`SETACTIVE ""`, `OK`)
	tc.cmd(`DELETESCRIPT "filters"`, `OK`)
	tc.cmd(`DELETESCRIPT "filters"`, `NO (NONEXISTENT) "no such script"`)
	tc.cmd(`LISTSCRIPTS`, `"other"`, `OK`)

	// Script count limit.
	for i := 1; i < store.SieveMaxScripts; i++ {
		tc.cmd(fmt.Sprintf(`PUTSCRIPT "s%d" "keep;"`, i), `OK`)
	}
	tc.cmd(`PUTSCRIPT "toomany" "keep;"`, fmt.Sprintf(`NO (QUOTA/MAXSCRIPTS) "too many scripts, max %d"`, store.SieveMaxScripts))
	tc.cmd(`HAVESPACE "toomany" 10`, fmt.Sprintf(`NO (QUOTA/MAXSCRIPTS) "too many scripts, max %d"`, store.SieveMaxScripts))
	tc.cmd(`HAVESPACE "s1" 10`, `OK`)

	// Syntax.
	tc.cmd(`NOOP`, `OK "done"`)
	tc.cmd(`NOOP "STARTTLS-SYNC-42"`, `OK (TAG "STARTTLS-SYNC-42") "done"`)
	tc.cmd(`BOGUS`, `NO "unknown command"`)
	tc.cmd(`GETSCRIPT`, `NO "expected string"`)
	tc.cmd(`GETSCRIPT "a" "b"`, `NO "expected end of line"`)
	tc.cmd(`STARTTLS`, `NO "already authenticated"`)

	tc.cmd(`LOGOUT`, `OK "bye"`)
	// Nothing follows LOGOUT's OK: the server closes the connection.
	if rest, err := tc.br.ReadString('\n'); err != io.EOF {
		t.Fatalf("after logout: read %q, %v, want EOF", rest, err)
	}
	tc.close()
}

func TestStarttls(t *testing.T) {
	serverConfig := &tls.Config{Certificates: []tls.Certificate{fakeCert(t)}}
	tc := start(t, serverConfig, false)
	defer tc.close()

	tc.expect(
		`"IMPLEMENTATION" "mox"`,
		`"SASL" ""`,
		sieveCaps,
		`"STARTTLS"`,
		`"MAXREDIRECTS" "5"`,
		`"VERSION" "1.0"`,
		`OK "mox managesieve ready"`,
	)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("mjl@mox.example", password)+`"`, `NO (ENCRYPT-NEEDED) "tls required for authentication"`)
	tc.cmd(`STARTTLS`, `OK "begin tls negotiation"`)

	tlsConn := tls.Client(tc.conn, &tls.Config{InsecureSkipVerify: true})
	err := tlsConn.Handshake()
	tcheck(t, err, "tls handshake")
	tc.conn = tlsConn
	tc.br = bufio.NewReader(tlsConn)

	// Capabilities are sent again after TLS.
	tc.expect(
		`"IMPLEMENTATION" "mox"`,
		`"SASL" "SCRAM-SHA-256-PLUS SCRAM-SHA-1-PLUS SCRAM-SHA-256 SCRAM-SHA-1 PLAIN"`,
		sieveCaps,
		`"MAXREDIRECTS" "5"`,
		`"VERSION" "1.0"`,
		`OK "tls active"`,
	)
	tc.cmd(`STARTTLS`, `NO "tls already active"`)

	// PLAIN without initial response, with the response as literal.
	tc.write(`AUTHENTICATE "PLAIN"` + "\r\n")
	if line := tc.readLine(); line != `""` {
		t.Fatalf("got %q, expected empty challenge", line)
	}
	tc.cmd(literal(plain("mjl@mox.example", password)), `OK "authenticated"`)
	tc.cmd(`LOGOUT`, `OK "bye"`)
}

func TestScram(t *testing.T) {
	test := func(mech string, tlsConn bool, password string) {
		t.Helper()
		var tc *testconn
		if tlsConn {
			tc = start(t, &tls.Config{Certificates: []tls.Certificate{fakeCert(t)}}, false)
		} else {
			tc = start(t, nil, true)
		}
		defer tc.close()
		tc.response() // Greeting.

		var cs *tls.ConnectionState
		if tlsConn {
			tc.cmdStatus(`STARTTLS`, "OK")
			c := tls.Client(tc.conn, &tls.Config{InsecureSkipVerify: true})
			err := c.Handshake()
			tcheck(t, err, "tls handshake")
			tc.conn = c
			tc.br = bufio.NewReader(c)
			tc.response()
			state := c.ConnectionState()
			cs = &state
		}

		sc := scram.NewClient(sha256.New, "mjl@mox.example", "", false, cs)
		clientFirst, err := sc.ClientFirst()
		tcheck(t, err, "scram client first")
		tc.write(fmt.Sprintf(`AUTHENTICATE "%s" "%s"`+"\r\n", mech, base64.StdEncoding.EncodeToString([]byte(clientFirst))))
		line := tc.readLine()
		serverFirst, err := base64.StdEncoding.DecodeString(strings.Trim(line, `"`))
		tcheck(t, err, "decode server first")
		clientFinal, err := sc.ServerFirst(serverFirst, password)
		tcheck(t, err, "scram server first")
		tc.write(`"` + base64.StdEncoding.EncodeToString([]byte(clientFinal)) + `"` + "\r\n")
		l := tc.response()
		last := l[len(l)-1]
		const prefix = `OK (SASL "`
		if !strings.HasPrefix(last, prefix) {
			t.Fatalf("got %q, expected OK with SASL response code", last)
		}
		s := last[len(prefix):]
		serverFinal, err := base64.StdEncoding.DecodeString(s[:strings.IndexByte(s, '"')])
		tcheck(t, err, "decode server final")
		err = sc.ServerFinal(serverFinal)
		tcheck(t, err, "scram server final")
		tc.cmdStatus(`LISTSCRIPTS`, "OK")
	}
	test("SCRAM-SHA-256", false, password)
	test("SCRAM-SHA-256-PLUS", true, password)
	app, info, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	defer func() {
		err := store.AppPasswordRemove(ctxbg, "mjl", info.ID)
		tcheck(t, err, "remove app password")
	}()
	test("SCRAM-SHA-256", false, app)
	test("SCRAM-SHA-256-PLUS", true, app)

	// Bad password.
	tc := start(t, nil, true)
	defer tc.close()
	tc.response()
	sc := scram.NewClient(sha256.New, "mjl@mox.example", "", false, nil)
	clientFirst, err := sc.ClientFirst()
	tcheck(t, err, "scram client first")
	tc.write(fmt.Sprintf(`AUTHENTICATE "SCRAM-SHA-256" "%s"`+"\r\n", base64.StdEncoding.EncodeToString([]byte(clientFirst))))
	serverFirst, err := base64.StdEncoding.DecodeString(strings.Trim(tc.readLine(), `"`))
	tcheck(t, err, "decode server first")
	clientFinal, err := sc.ServerFirst(serverFirst, "wrong")
	tcheck(t, err, "scram server first")
	tc.cmd(`"`+base64.StdEncoding.EncodeToString([]byte(clientFinal))+`"`, `NO "bad credentials"`)

	// Abort.
	tc.write(`AUTHENTICATE "PLAIN"` + "\r\n")
	tc.readLine()
	tc.cmd(`"*"`, `NO "authentication aborted"`)
}

// A system account's password is refused, by PLAIN and by SCRAM, which checks
// the password on its own path.
func TestSystemAccount(t *testing.T) {
	tc := start(t, nil, true)
	defer tc.close()
	tc.response()
	refused := `NO "login disabled for account: system mailbox"`

	// A send key is for submission only.
	acc, err := store.OpenAccount(pkglog, "system", false)
	tcheck(t, err, "open account")
	key, _, err := acc.SendKeyCreate(ctxbg, "website")
	tcheck(t, err, "create send key")
	err = acc.Close()
	tcheck(t, err, "close account")
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("system@mox.example", key)+`"`, `NO "bad credentials"`)

	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("system@mox.example", password)+`"`, refused)
	tc.cmd(`AUTHENTICATE "PLAIN" "`+plain("system@mox.example", "wrong")+`"`, `NO "bad credentials"`)

	sc := scram.NewClient(sha256.New, "system@mox.example", "", false, nil)
	clientFirst, err := sc.ClientFirst()
	tcheck(t, err, "scram client first")
	tc.write(fmt.Sprintf(`AUTHENTICATE "SCRAM-SHA-256" "%s"`+"\r\n", base64.StdEncoding.EncodeToString([]byte(clientFirst))))
	serverFirst, err := base64.StdEncoding.DecodeString(strings.Trim(tc.readLine(), `"`))
	tcheck(t, err, "decode server first")
	clientFinal, err := sc.ServerFirst(serverFirst, password)
	tcheck(t, err, "scram server first")
	tc.cmd(`"`+base64.StdEncoding.EncodeToString([]byte(clientFinal))+`"`, refused)
}
