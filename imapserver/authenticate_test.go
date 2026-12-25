package imapserver

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"hash"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mjl-/mox/imapclient"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/scram"
	"github.com/mjl-/mox/store"
)

func TestAuthenticateLogin(t *testing.T) {
	// NFD username and PRECIS-cleaned password.
	tc := start(t, false)
	tc.client.Login("mo\u0301x@mox.example", password1)
	tc.close()
}

func TestAuthenticatePlain(t *testing.T) {
	tc := start(t, false)

	tc.transactf("no", "authenticate bogus ")
	tc.transactf("bad", "authenticate plain not base64...")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000baduser\u0000badpass")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000badpass")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl\u0000badpass"))) // Need email, not account.
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000test")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000test"+password0)))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("bad", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000")))
	tc.xcode(nil)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("other\u0000mjl@mox.example\u0000"+password0)))
	tc.xcodeWord("AUTHORIZATIONFAILED")
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
	tc.close()

	tc = start(t, false)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("mjl@mox.example\u0000mjl@mox.example\u0000"+password0)))
	tc.close()

	// NFD username and PRECIS-cleaned password.
	tc = start(t, false)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("mo\u0301x@mox.example\u0000mo\u0301x@mox.example\u0000"+password1)))
	tc.close()

	tc = start(t, false)
	tc.client.AuthenticatePlain("mjl@mox.example", password0)
	tc.close()

	tc = start(t, false)
	defer tc.close()

	tc.cmdf("", "authenticate plain")
	tc.readprefixline("+ ")
	tc.writelinef("*") // Aborts.
	tc.readstatus("bad")

	tc.cmdf("", "authenticate plain")
	tc.readprefixline("+ ")
	tc.writelinef("%s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
	tc.readstatus("ok")
}

func TestLoginDisabled(t *testing.T) {
	tc := start(t, false)
	defer tc.close()

	acc, err := store.OpenAccount(pkglog, "disabled", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	err = acc.Close()
	tcheck(t, err, "close account")

	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000disabled@mox.example\u0000test1234")))
	tc.xcode(nil)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000disabled@mox.example\u0000bogus")))
	tc.xcodeWord("AUTHENTICATIONFAILED")

	tc.transactf("no", "login disabled@mox.example test1234")
	tc.xcode(nil)
	tc.transactf("no", "login disabled@mox.example bogus")
	tc.xcodeWord("AUTHENTICATIONFAILED")
}

func TestAuthenticateSCRAMSHA1(t *testing.T) {
	testAuthenticateSCRAM(t, false, "SCRAM-SHA-1", sha1.New)
}

func TestAuthenticateSCRAMSHA256(t *testing.T) {
	testAuthenticateSCRAM(t, false, "SCRAM-SHA-256", sha256.New)
}

func TestAuthenticateSCRAMSHA1PLUS(t *testing.T) {
	testAuthenticateSCRAM(t, true, "SCRAM-SHA-1-PLUS", sha1.New)
}

func TestAuthenticateSCRAMSHA256PLUS(t *testing.T) {
	testAuthenticateSCRAM(t, true, "SCRAM-SHA-256-PLUS", sha256.New)
}

func testAuthenticateSCRAM(t *testing.T, tls bool, method string, h func() hash.Hash) {
	tc := startArgs(t, false, true, tls, true, true, "mjl")
	tc.client.AuthenticateSCRAM(method, h, "mjl@mox.example", password0)
	tc.close()

	auth := func(status string, serverFinalError error, username, password string) {
		t.Helper()

		noServerPlus := false
		sc := scram.NewClient(h, username, "", noServerPlus, tc.client.TLSConnectionState())
		clientFirst, err := sc.ClientFirst()
		tc.check(err, "scram clientFirst")
		tc.client.WriteCommandf("", "authenticate %s %s", method, base64.StdEncoding.EncodeToString([]byte(clientFirst)))

		xreadContinuation := func() []byte {
			line, err := tc.client.ReadContinuation()
			tcheck(t, err, "read continuation")
			buf, err := base64.StdEncoding.DecodeString(line)
			tc.check(err, "parsing base64 from remote")
			return buf
		}

		serverFirst := xreadContinuation()
		clientFinal, err := sc.ServerFirst(serverFirst, password)
		tc.check(err, "scram clientFinal")
		tc.writelinef("%s", base64.StdEncoding.EncodeToString([]byte(clientFinal)))

		serverFinal := xreadContinuation()
		err = sc.ServerFinal(serverFinal)
		if serverFinalError == nil {
			tc.check(err, "scram serverFinal")
		} else if err == nil || !errors.Is(err, serverFinalError) {
			t.Fatalf("server final, got err %#v, expected %#v", err, serverFinalError)
		}
		if serverFinalError != nil {
			tc.writelinef("*")
		} else {
			tc.writelinef("")
		}
		resp, err := tc.client.ReadResponse()
		tc.check(err, "read response")
		if string(resp.Status) != strings.ToUpper(status) {
			tc.t.Fatalf("got status %q, expected %q", resp.Status, strings.ToUpper(status))
		}
	}

	tc = startArgs(t, false, true, tls, true, true, "mjl")
	auth("no", scram.ErrInvalidProof, "mjl@mox.example", "badpass")
	auth("no", scram.ErrInvalidProof, "mjl@mox.example", "")
	// todo: server aborts due to invalid username. we should probably make client continue with fake determinisitically generated salt and result in error in the end.
	// auth("no", nil, "other@mox.example", password0)

	tc.transactf("no", "authenticate bogus ")
	tc.transactf("bad", "authenticate %s not base64...", method)
	tc.transactf("no", "authenticate %s %s", method, base64.StdEncoding.EncodeToString([]byte("bad data")))

	// Send keys are only for submission.
	acc, err := store.OpenAccount(pkglog, "mjl", false)
	tcheck(t, err, "open account")
	key, _, err := acc.SendKeyCreate(ctxbg, "printer")
	tcheck(t, err, "create send key")
	tcheck(t, acc.Close(), "close account")
	auth("no", scram.ErrInvalidProof, "mjl@mox.example", key)

	// NFD username, with PRECIS-cleaned password.
	auth("ok", nil, "mo\u0301x@mox.example", password1)

	tc.close()

	tc = startArgs(t, false, true, tls, true, true, "mjl")
	app, _, err := store.AppPasswordCreate(ctxbg, "mjl", "phone", store.AppPasswordMail)
	tcheck(t, err, "create app password")
	auth("ok", nil, "mjl@mox.example", app)
	waitLoginAttempt(t, "mjl", func(la store.LoginAttempt) bool {
		return la.AuthMech == strings.ToLower(method) && la.UserAgent == "phone" && la.Result == store.AuthSuccess
	})
	tc.close()
}

// CRAM-MD5 is gone: its stored secret signed in like the password. It is
// neither advertised nor accepted.
func TestAuthenticateCRAMMD5(t *testing.T) {
	tc := start(t, false)
	defer tc.close()

	tc.transactf("ok", "capability")
	var caps imapclient.UntaggedCapability
	tuntagged(t, tc.lastResponse.Untagged[0], &caps)
	for _, c := range caps {
		if strings.EqualFold(string(c), "AUTH=CRAM-MD5") {
			t.Fatalf("capabilities %v still include AUTH=CRAM-MD5", caps)
		}
	}
	tc.transactf("no", "authenticate CRAM-MD5")
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
}

func TestAuthenticateTLSClientCert(t *testing.T) {
	tc := startArgsMore(t, false, true, true, nil, nil, true, true, "mjl", nil)
	tc.transactf("no", "authenticate external ") // No TLS auth.
	tc.close()

	// Create a certificate, register its public key with account, and make a tls
	// client config that sends the certificate.
	clientCert0 := fakeCert(t, true)
	clientConfig := tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{clientCert0},
	}

	tlspubkey, err := store.ParseTLSPublicKeyCert(clientCert0.Certificate[0])
	tcheck(t, err, "parse certificate")
	tlspubkey.Account = "mjl"
	tlspubkey.LoginAddress = "mjl@mox.example"
	tlspubkey.NoIMAPPreauth = true

	addClientCert := func() error {
		return store.TLSPublicKeyAdd(ctxbg, &tlspubkey)
	}

	// No preauth, explicit authenticate with TLS.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	if tc.client.Preauth {
		t.Fatalf("preauthentication while not configured for tls public key")
	}
	tc.transactf("ok", "authenticate external ")
	tc.close()

	// External with explicit username.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	if tc.client.Preauth {
		t.Fatalf("preauthentication while not configured for tls public key")
	}
	tc.transactf("ok", "authenticate external %s", base64.StdEncoding.EncodeToString([]byte("mjl@mox.example")))
	tc.close()

	// No preauth, also allow other mechanisms.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
	tc.close()

	// No preauth, also allow other username for same account.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000móx@mox.example\u0000"+password0)))
	tc.close()

	// No preauth, other mechanism must be for same account.
	acc, err := store.OpenAccount(pkglog, "other", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	err = acc.Close()
	tcheck(t, err, "close account")
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000other@mox.example\u0000test1234")))
	tc.close()

	// Starttls and external auth.
	tc = startArgsMore(t, false, true, false, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.client.StartTLS(&clientConfig)
	tc.transactf("ok", "authenticate external =")
	tc.close()

	tlspubkey.NoIMAPPreauth = false
	err = store.TLSPublicKeyUpdate(ctxbg, &tlspubkey)
	tcheck(t, err, "update tls public key")

	// With preauth, no authenticate command needed/allowed.
	// Already set up tls session ticket cache, for next test.
	serverConfig := tls.Config{
		Certificates: []tls.Certificate{fakeCert(t, false)},
	}
	ctx, cancel := context.WithCancel(ctxbg)
	defer cancel()
	mox.StartTLSSessionTicketKeyRefresher(ctx, pkglog, &serverConfig)
	clientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(10)
	tc = startArgsMore(t, false, true, true, &serverConfig, &clientConfig, false, true, "mjl", addClientCert)
	if !tc.client.Preauth {
		t.Fatalf("not preauthentication while configured for tls public key")
	}
	cs := tc.conn.(*tls.Conn).ConnectionState()
	if cs.DidResume {
		t.Fatalf("tls connection was resumed")
	}
	tc.transactf("no", "authenticate external ") // Not allowed, already in authenticated state.
	tc.close()

	// Authentication works with TLS resumption.
	tc = startArgsMore(t, false, true, true, &serverConfig, &clientConfig, false, true, "mjl", addClientCert)
	if !tc.client.Preauth {
		t.Fatalf("not preauthentication while configured for tls public key")
	}
	cs = tc.conn.(*tls.Conn).ConnectionState()
	if !cs.DidResume {
		t.Fatalf("tls connection was not resumed")
	}
	// Check that operations that require an account work.
	tc.client.Enable(imapclient.CapIMAP4rev2)
	received, err := time.Parse(time.RFC3339, "2022-11-16T10:01:00+01:00")
	tc.check(err, "parse time")
	tc.client.Append("inbox", makeAppendTime(exampleMsg, received))
	tc.client.Select("inbox")
	tc.close()

	// Authentication with unknown key should fail.
	// todo: less duplication, change startArgs so this can be merged into it.
	err = store.Close()
	tcheck(t, err, "store close")
	os.RemoveAll("../testdata/imap/data")
	err = store.Init(ctxbg)
	tcheck(t, err, "store init")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/imap/mox.conf")
	mox.MustLoadConfig(true, false)
	switchStop := store.Switchboard()
	defer switchStop()

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	done := make(chan struct{})
	defer func() { <-done }()
	connCounter++
	cid := connCounter
	go func() {
		defer serverConn.Close()
		serve("test", cid, &serverConfig, serverConn, true, false, false, false, "")
		close(done)
	}()

	clientConfig.ClientSessionCache = nil
	clientConn = tls.Client(clientConn, &clientConfig)
	// note: It's not enough to do a handshake and check if that was successful. If the
	// client cert is not acceptable, we only learn after the handshake, when the first
	// data messages are exchanged.
	buf := make([]byte, 100)
	_, err = clientConn.Read(buf)
	if err == nil {
		t.Fatalf("tls handshake with unknown client certificate succeeded")
	}
	if alert, ok := mox.AsTLSAlert(err); !ok || alert != 42 {
		t.Fatalf("got err %#v, expected tls 'bad certificate' alert", err)
	}
}

// A system account's password works on no sign-in method; the account exists
// only to receive and, with a send key, to submit.
func TestSystemAccount(t *testing.T) {
	tc := start(t, false)
	defer tc.close()

	acc, err := store.OpenAccount(pkglog, "system", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	key, _, err := acc.SendKeyCreate(ctxbg, "website")
	tcheck(t, err, "create send key")
	err = acc.Close()
	tcheck(t, err, "close account")

	// A send key is for submission only.
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000system@mox.example\u0000"+key)))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "login system@mox.example %s", key)
	tc.xcodeWord("AUTHENTICATIONFAILED")

	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000system@mox.example\u0000test1234")))
	tc.xcode(nil)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000system@mox.example\u0000bogus")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "login system@mox.example test1234")
	tc.xcode(nil)

	// SCRAM checks the password without OpenEmailAuth; it must refuse too.
	sc := scram.NewClient(sha256.New, "system@mox.example", "", false, nil)
	clientFirst, err := sc.ClientFirst()
	tcheck(t, err, "scram client first")
	tc.client.WriteCommandf("", "authenticate SCRAM-SHA-256 %s", base64.StdEncoding.EncodeToString([]byte(clientFirst)))
	line, err := tc.client.ReadContinuation()
	tcheck(t, err, "read server first")
	serverFirst, err := base64.StdEncoding.DecodeString(line)
	tcheck(t, err, "decode server first")
	clientFinal, err := sc.ServerFirst(serverFirst, "test1234")
	tcheck(t, err, "scram client final")
	tc.writelinef("%s", base64.StdEncoding.EncodeToString([]byte(clientFinal)))
	line, err = tc.client.ReadContinuation()
	tcheck(t, err, "read server final")
	serverFinal, err := base64.StdEncoding.DecodeString(line)
	tcheck(t, err, "decode server final")
	tcheck(t, sc.ServerFinal(serverFinal), "scram proof, the password is right")
	tc.writelinef("")
	resp, err := tc.client.ReadResponse()
	tcheck(t, err, "read response")
	if resp.Status != "NO" {
		t.Fatalf("scram-sha-256 sign-in to system account: got %q, want NO", resp.Status)
	}

	// Login attempts are written in the background.
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		las, err := store.LoginAttemptList(context.Background(), "system", 10)
		tcheck(t, err, "list login attempts")
		if slices.ContainsFunc(las, func(la store.LoginAttempt) bool { return la.Result == store.AuthSystemAccount }) {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("no login attempt recorded with result %q: %v", store.AuthSystemAccount, las)
		}
	}
}

// Test that escaped backslashes and quotes in a quoted string are parsed, e.g. in
// a password with LOGIN.
func TestLoginQuotedEscapes(t *testing.T) {
	tc := start(t, false)
	defer tc.close()

	acc, err := store.OpenAccount(pkglog, "mjl", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, `te\st"1234\`)
	tcheck(t, err, "set password")
	err = acc.Close()
	tcheck(t, err, "close account")

	tc.transactf("bad", `login mjl@mox.example "te\st"`) // Invalid escape.
	tc.transactf("no", `login mjl@mox.example "te\\st\"1234"`)
	tc.transactf("ok", `login mjl@mox.example "te\\st\"1234\\"`)
}

type syncBuffer struct {
	sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.Lock()
	defer b.Unlock()
	return b.buf.String()
}

// Test that credentials in LOGIN and AUTHENTICATE commands with a syntax error
// are not logged.
func TestSyntaxErrorCredentialsNotLogged(t *testing.T) {
	var logbuf syncBuffer
	connLogger = slog.New(slog.NewTextHandler(&logbuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	defer func() {
		connLogger = nil
	}()

	tc := start(t, false)
	tc.transactf("bad", `login mjl@mox.example "secret\x"`)   // Invalid escape.
	tc.transactf("bad", `authenticate plain c2VjcmV0 secret`) // Leftover data.
	tc.transactf("bad", `logout badarg`)                      // Not credentials, line is logged.
	tc.close()

	logs := logbuf.String()
	if strings.Contains(logs, "secret") || strings.Contains(logs, "c2VjcmV0") {
		t.Fatalf("credentials logged:\n%s", logs)
	}
	if !strings.Contains(logs, "logout badarg") {
		t.Fatalf("line with syntax error not logged for non-credential command:\n%s", logs)
	}
}
