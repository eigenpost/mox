package store

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
)

// fakeLegacyIMAP is a minimal IMAP server that accepts LOGIN for one username
// and password, parsing quoted strings and synchronizing literals like a real
// server.
type fakeLegacyIMAP struct {
	ln       net.Listener
	username string
	password string
	logins   atomic.Int32 // Number of LOGIN commands received.
}

func newFakeLegacyIMAP(t *testing.T, username, password string) *fakeLegacyIMAP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tcheck(t, err, "listen")
	f := &fakeLegacyIMAP{ln: ln, username: username, password: password}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeLegacyIMAP) addr() string {
	return f.ln.Addr().String()
}

func (f *fakeLegacyIMAP) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	fmt.Fprintf(conn, "* OK fake ready\r\n")

	// readAstring parses a quoted string or a literal from the command at line,
	// reading the literal's data from the connection.
	readAstring := func(line string) (string, string, error) {
		if strings.HasPrefix(line, `"`) {
			var b strings.Builder
			for i := 1; i < len(line); i++ {
				switch line[i] {
				case '\\':
					i++
					b.WriteByte(line[i])
				case '"':
					return b.String(), strings.TrimPrefix(line[i+1:], " "), nil
				default:
					b.WriteByte(line[i])
				}
			}
			return "", "", fmt.Errorf("unterminated quoted string")
		}
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			n, err := strconv.Atoi(line[1 : len(line)-1])
			if err != nil {
				return "", "", err
			}
			fmt.Fprintf(conn, "+ go ahead\r\n")
			buf := make([]byte, n)
			if _, err := io.ReadFull(br, buf); err != nil {
				return "", "", err
			}
			rest, err := br.ReadString('\n')
			if err != nil {
				return "", "", err
			}
			return string(buf), strings.TrimPrefix(strings.TrimRight(rest, "\r\n"), " "), nil
		}
		return "", "", fmt.Errorf("not a string: %q", line)
	}

	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		tag, cmd, _ := strings.Cut(line, " ")
		switch {
		case strings.HasPrefix(cmd, "LOGIN "):
			f.logins.Add(1)
			user, rest, err := readAstring(strings.TrimPrefix(cmd, "LOGIN "))
			if err != nil {
				fmt.Fprintf(conn, "%s BAD %v\r\n", tag, err)
				continue
			}
			pass, _, err := readAstring(rest)
			if err != nil {
				fmt.Fprintf(conn, "%s BAD %v\r\n", tag, err)
				continue
			}
			if user == f.username && pass == f.password {
				fmt.Fprintf(conn, "* CAPABILITY IMAP4rev1\r\n%s OK logged in\r\n", tag)
			} else {
				fmt.Fprintf(conn, "%s NO [AUTHENTICATIONFAILED] bad credentials\r\n", tag)
			}
		case cmd == "LOGOUT":
			fmt.Fprintf(conn, "* BYE\r\n%s OK bye\r\n", tag)
			return
		default:
			fmt.Fprintf(conn, "%s BAD unknown command\r\n", tag)
		}
	}
}

func TestLegacyIMAPLogin(t *testing.T) {
	const timeout = 5 * time.Second

	test := func(password, tryPassword string, expErr error) {
		t.Helper()
		f := newFakeLegacyIMAP(t, "info@example.com", password)
		err := legacyIMAPLogin(f.addr(), timeout, "info@example.com", tryPassword)
		if err != expErr {
			t.Fatalf("password %q: got err %v, expected %v", tryPassword, err, expErr)
		}
		if f.logins.Load() != 1 {
			t.Fatalf("got %d logins, expected 1", f.logins.Load())
		}
	}

	test("secret123", "secret123", nil)
	test("secret123", "wrong", errLegacyRejected)
	// Quote and backslash go in a quoted string.
	test(`a"b\c d`, `a"b\c d`, nil)
	// Non-ASCII goes in a literal.
	test("pässwörd€", "pässwörd€", nil)
	test("pässwörd€", "passwörd€", errLegacyRejected)

	// Nothing listening.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tcheck(t, err, "listen")
	addr := ln.Addr().String()
	ln.Close()
	err = legacyIMAPLogin(addr, timeout, "info@example.com", "secret123")
	if err == nil || err == errLegacyRejected {
		t.Fatalf("got err %v, expected connection error", err)
	}
}

func TestOpenEmailAuthLegacy(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()

	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}()

	hasPassword := func() bool {
		t.Helper()
		_, err := bstore.QueryDB[Password](ctxbg, acc.DB).Get()
		if err != nil && err != bstore.ErrAbsent {
			tcheck(t, err, "get password")
		}
		return err == nil
	}

	auth := func(password string, expErr error) {
		t.Helper()
		a, _, err := OpenEmailAuth(log, "mjl@mox.example", password, false)
		if expErr == nil {
			tcheck(t, err, "open email auth")
			err = a.Close()
			tcheck(t, err, "close account")
		} else if err != expErr {
			t.Fatalf("got err %v, expected %v", err, expErr)
		}
	}

	setLegacy := func(addr string) {
		mox.Conf.Static.LegacyAuth = &config.LegacyAuth{IMAPAddress: addr, Timeout: 5 * time.Second}
	}
	defer func() { mox.Conf.Static.LegacyAuth = nil }()

	// Without legacy server configured, an account without password can't sign in.
	auth("pässword-1", ErrUnknownCredentials)

	// A password mox won't store (too short) still signs in, and the old server is
	// asked each time.
	short := newFakeLegacyIMAP(t, "mjl@mox.example", "short")
	setLegacy(short.addr())
	auth("short", nil)
	auth("short", nil)
	if n := short.logins.Load(); n != 2 {
		t.Fatalf("got %d legacy logins, expected 2", n)
	}
	if hasPassword() {
		t.Fatalf("short password was stored")
	}

	f := newFakeLegacyIMAP(t, "mjl@mox.example", "pässword-1")
	setLegacy(f.addr())

	// Old server says NO.
	auth("wrong-password", ErrUnknownCredentials)
	if hasPassword() {
		t.Fatalf("password stored after rejected login")
	}

	// Old server says OK, the password is carried over.
	auth("pässword-1", nil)
	if !hasPassword() {
		t.Fatalf("password not stored after legacy login")
	}
	if n := f.logins.Load(); n != 2 {
		t.Fatalf("got %d legacy logins, expected 2", n)
	}

	// With a password stored, the old server is never asked, also not for a wrong
	// password.
	auth("other-password", ErrUnknownCredentials)
	auth("pässword-1", nil)
	if n := f.logins.Load(); n != 2 {
		t.Fatalf("got %d legacy logins, expected 2", n)
	}

	// Signing in still works with the old server gone.
	f.ln.Close()
	auth("pässword-1", nil)

	// After clearing the password, an unreachable old server fails sign-in, also
	// for the password that was cached as successful.
	err = acc.ClearPassword(log)
	tcheck(t, err, "clear password")
	if hasPassword() {
		t.Fatalf("password still present after clearing")
	}
	auth("pässword-1", ErrUnknownCredentials)

	// With the old server back, the next sign-in carries the password over again.
	f2 := newFakeLegacyIMAP(t, "mjl@mox.example", "pässword-2")
	setLegacy(f2.addr())
	auth("pässword-1", ErrUnknownCredentials)
	auth("pässword-2", nil)
	auth("pässword-2", nil)
	if n := f2.logins.Load(); n != 2 {
		t.Fatalf("got %d legacy logins, expected 2", n)
	}
}
