// Package managesieve implements a ManageSieve server, RFC 5804, for managing the
// Sieve scripts of an account. The active script filters incoming messages at
// delivery, see package sieve and the smtpserver.
package managesieve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/moxio"
	"github.com/mjl-/mox/ratelimit"
	"github.com/mjl-/mox/scram"
	"github.com/mjl-/mox/sieve"
	"github.com/mjl-/mox/store"
)

var (
	metricConnection = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "mox_managesieve_connection_total",
			Help: "Incoming ManageSieve connections.",
		},
	)
	metricCommands = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "mox_managesieve_command_duration_seconds",
			Help:    "ManageSieve command duration and result codes in seconds.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.100, 0.5, 1, 5, 10, 20},
		},
		[]string{
			"cmd",
			"result", // ok, no, ioerror, panic
		},
	)
)

// Delays after bad behaviour. Tests set these to zero.
var authFailDelay = time.Second

var limiterConnectionrate, limiterConnections *ratelimit.Limiter

func init() {
	limitersInit()
}

func limitersInit() {
	mox.LimitersInit()
	// The same limits as IMAP: a webmail serving many users connects from one
	// IP, typically with a connection per request.
	limiterConnectionrate = &ratelimit.Limiter{
		WindowLimits: []ratelimit.WindowLimit{
			{
				Window: time.Minute,
				Limits: [...]int64{300, 900, 2700},
			},
		},
	}
	limiterConnections = &ratelimit.Limiter{
		WindowLimits: []ratelimit.WindowLimit{
			{
				Window: time.Duration(math.MaxInt64), // All of time.
				Limits: [...]int64{30, 90, 270},
			},
		},
	}
}

// Limits on what a client can send. Scripts are sent as literals and are limited
// by the account limits, a bit more is read so a too large script gets a proper
// error.
const (
	maxLineLength    = 8 * 1024
	maxLiteralLength = store.SieveMaxScriptSize + 64*1024
)

var errIO = errors.New("io error")

// errLogout ends the connection after LOGOUT's OK, which is the last thing the
// server sends, RFC 5804 section 2.3.
var errLogout = errors.New("logout")

// response is a NO or BYE response, raised with panic and handled by the command
// loop.
type response struct {
	status string // "NO" or "BYE".
	code   string // Optional response code, e.g. "NONEXISTENT".
	msg    string
}

func xno(code, format string, args ...any) {
	panic(response{"NO", code, fmt.Sprintf(format, args...)})
}

func xbye(format string, args ...any) {
	panic(response{"BYE", "", fmt.Sprintf(format, args...)})
}

func xcheckf(err error, format string, args ...any) {
	if err != nil {
		panic(fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), err))
	}
}

// Listen prepares the listeners. Serve must be called to start accepting
// connections.
func Listen() {
	names := slices.Sorted(maps.Keys(mox.Conf.Static.Listeners))
	for _, name := range names {
		listener := mox.Conf.Static.Listeners[name]
		if !listener.ManageSieve.Enabled {
			continue
		}
		var tlsConfig *tls.Config
		if listener.TLS != nil {
			tlsConfig = listener.TLS.Config
		}
		port := config.Port(listener.ManageSieve.Port, 4190)
		for _, ip := range listener.IPs {
			listen1(name, ip, port, tlsConfig, listener.ManageSieve.NoRequireSTARTTLS)
		}
	}
}

var servers []func()

func listen1(listenerName, ip string, port int, tlsConfig *tls.Config, noRequireSTARTTLS bool) {
	log := mlog.New("managesieve", nil)
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	if os.Getuid() == 0 {
		log.Print("listening for managesieve", slog.String("listener", listenerName), slog.String("addr", addr))
	}
	ln, err := mox.Listen(mox.Network(ip), addr)
	if err != nil {
		log.Fatalx("managesieve: listen", err, slog.String("listener", listenerName))
	}

	// Own copy of the TLS config, see imapserver for why.
	if tlsConfig != nil {
		tlsConfig = tlsConfig.Clone()
		mox.StartTLSSessionTicketKeyRefresher(mox.Shutdown, log, tlsConfig)
	}

	serve := func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Infox("managesieve: accept", err, slog.String("listener", listenerName))
				continue
			}
			metricConnection.Inc()
			go serve(listenerName, mox.Cid(), tlsConfig, conn, noRequireSTARTTLS)
		}
	}
	servers = append(servers, serve)
}

// Serve starts serving on all listeners, launching a goroutine per listener.
func Serve() {
	for _, serve := range servers {
		go serve()
	}
	servers = nil
}

type conn struct {
	cid               int64
	conn              net.Conn
	tls               bool
	tr                *moxio.TraceReader
	br                *bufio.Reader
	tw                *moxio.TraceWriter
	bw                *bufio.Writer
	log               mlog.Log
	remoteIP          net.IP // Of the client, from a PROXY header if the peer is a trusted proxy.
	proxied           bool   // Whether remoteIP came from a PROXY header.
	baseTLSConfig     *tls.Config
	noRequireSTARTTLS bool
	localConn         bool // Whether the peer, a trusted proxy included, is a program on this machine.
	listenerName      string

	username   string // Set when authenticated.
	account    *store.Account
	authFailed int

	loginAttempt *store.LoginAttempt

	// For connections signed in with an identity access token: set by another
	// goroutine when the token's session ends, after which reads fail and the
	// connection closes.
	sessionEnded     atomic.Bool
	stopSessionWatch func()
}

// logbg returns a logger for use in another goroutine, such as for login attempts:
// c.log reads fields of the connection when it logs, which may be changing by then.
func (c *conn) logbg() mlog.Log {
	log := mlog.New("managesieve", nil).WithCid(c.cid)
	if c.username != "" {
		log = log.With(slog.String("username", c.username))
	}
	return log
}

func serve(listenerName string, cid int64, tlsConfig *tls.Config, nc net.Conn, noRequireSTARTTLS bool) {
	var remoteIP net.IP
	if a, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
		remoteIP = a.IP
	} else {
		// For tests.
		remoteIP = net.ParseIP("127.0.0.10")
	}

	c := &conn{
		cid:               cid,
		conn:              nc,
		remoteIP:          remoteIP,
		baseTLSConfig:     tlsConfig,
		noRequireSTARTTLS: noRequireSTARTTLS,
		localConn:         mox.LocalConn(nc),
		listenerName:      listenerName,
	}
	// Also see (and possibly update) c.logbg, for logging in a goroutine.
	c.log = mlog.New("managesieve", nil).WithFunc(func() []slog.Attr {
		l := []slog.Attr{slog.Int64("cid", c.cid)}
		if c.username != "" {
			l = append(l, slog.String("username", c.username))
		}
		return l
	})
	c.setupIO()

	// A trusted proxy, such as a webmail, tells us which client it connects for in a
	// PROXY header, before the greeting.
	ip, proxied, err := mox.ProxyRemoteIP(nc, remoteIP)
	if err != nil {
		c.log.Infox("reading proxy header from trusted proxy, closing connection", err, slog.Any("proxy", nc.RemoteAddr()), slog.String("listener", listenerName))
		err := nc.Close()
		c.log.Check(err, "closing connection")
		return
	}
	c.remoteIP, c.proxied = ip, proxied

	c.log.Info("new connection", slog.Any("remote", c.remoteAddr()), slog.Any("local", c.conn.LocalAddr()), slog.String("listener", listenerName))

	defer func() {
		if c.stopSessionWatch != nil {
			c.stopSessionWatch()
		}
		err := c.conn.Close()
		c.log.Check(err, "closing connection")

		if c.account != nil {
			err := c.account.Close()
			c.log.Check(err, "closing account")
			c.account = nil
		}
		if c.loginAttempt != nil {
			store.LoginAttemptAdd(context.Background(), c.logbg(), *c.loginAttempt)
			c.loginAttempt = nil
		}

		x := recover()
		if x == nil || x == errLogout {
			c.log.Info("connection closed")
		} else if err, ok := x.(error); ok && (errors.Is(err, errIO) || mlog.IsClosed(err)) {
			c.log.Infox("connection closed", err)
		} else if r, ok := x.(response); ok && r.status == "BYE" {
			c.log.Info("connection closed", slog.String("reason", r.msg))
		} else {
			c.log.Error("unhandled panic", slog.Any("err", x))
			debug.PrintStack()
			metrics.PanicInc(metrics.Managesieve)
		}
	}()

	select {
	case <-mox.Shutdown.Done():
		c.xwriteResponse("BYE", "", "mox shutting down")
		return
	default:
	}

	if !c.limitAdd(limiterConnectionrate, 1) {
		c.xwriteResponse("BYE", "", "connection rate from your ip or network too high, slow down please")
		return
	}
	if !c.limitCanAdd(mox.LimiterFailedAuth, 1) {
		metrics.AuthenticationRatelimitedInc("managesieve")
		c.xwriteResponse("BYE", "", "too many authentication failures")
		return
	}
	if !c.limitAdd(limiterConnections, 1) {
		c.xwriteResponse("BYE", "", "too many open connections from your ip or network")
		return
	}
	defer c.limitAdd(limiterConnections, -1)

	mox.Connections.Register(nc, "managesieve", listenerName)
	defer mox.Connections.Unregister(nc)

	// The greeting is the capability list, RFC 5804 section 1.7.
	c.xwriteCapabilities()
	c.xwriteResponse("OK", "", "mox managesieve ready")

	for {
		c.command()
	}
}

func (c *conn) setupIO() {
	c.tr = moxio.NewTraceReader(c.log, "C: ", c.conn)
	c.br = bufio.NewReader(c.tr)
	c.tw = moxio.NewTraceWriter(c.log, "S: ", c.conn)
	c.bw = bufio.NewWriter(c.tw)
}

// command reads and executes a single command, writing the response.
func (c *conn) command() {
	var cmd string
	start := time.Now()
	result := "ok"
	defer func() {
		x := recover()
		if x == nil {
			metricCommands.WithLabelValues(cmd, result).Observe(float64(time.Since(start)) / float64(time.Second))
			return
		}
		if r, ok := x.(response); ok {
			result = strings.ToLower(r.status)
			metricCommands.WithLabelValues(cmd, result).Observe(float64(time.Since(start)) / float64(time.Second))
			c.xwriteResponse(r.status, r.code, r.msg)
			if r.status == "BYE" {
				panic(r)
			}
			return
		}
		if x == errLogout {
			metricCommands.WithLabelValues(cmd, result).Observe(float64(time.Since(start)) / float64(time.Second))
			panic(x)
		}
		if err, ok := x.(error); ok && (errors.Is(err, errIO) || mlog.IsClosed(err)) {
			metricCommands.WithLabelValues(cmd, "ioerror").Observe(float64(time.Since(start)) / float64(time.Second))
			panic(x)
		}
		metricCommands.WithLabelValues(cmd, "panic").Observe(float64(time.Since(start)) / float64(time.Second))
		c.log.Error("unhandled error in command", slog.Any("err", x), slog.String("cmd", cmd))
		debug.PrintStack()
		metrics.PanicInc(metrics.Managesieve)
		c.xwriteResponse("NO", "", "internal error")
	}()

	// Clients typically keep a connection only briefly, but editors may keep one open
	// while the user edits a script.
	err := c.conn.SetReadDeadline(time.Now().Add(30 * time.Minute))
	c.log.Check(err, "setting read deadline")
	// Checked after setting the deadline: the session watcher sets the flag before
	// it moves the deadline to now, so either we see the flag, or the read stops.
	if c.sessionEnded.Load() {
		c.xwriteResponse("BYE", "", "session ended")
		panic(fmt.Errorf("identity session ended (%w)", errIO))
	}

	cmd = strings.ToLower(c.xreadAtom())
	if cmd == "" {
		c.xskipLine()
		xno("", "missing command")
	}

	fn, ok := commands[cmd]
	if !ok {
		c.xskipLine()
		cmd = "(unknown)"
		xno("", "unknown command")
	}
	if c.account == nil && !preauthCommands[cmd] {
		c.xskipLine()
		xno("", "authenticate first")
	}
	fn(c)
}

var commands = map[string]func(c *conn){
	"capability":   (*conn).cmdCapability,
	"starttls":     (*conn).cmdStarttls,
	"authenticate": (*conn).cmdAuthenticate,
	"logout":       (*conn).cmdLogout,
	"noop":         (*conn).cmdNoop,
	"havespace":    (*conn).cmdHavespace,
	"putscript":    (*conn).cmdPutscript,
	"listscripts":  (*conn).cmdListscripts,
	"setactive":    (*conn).cmdSetactive,
	"getscript":    (*conn).cmdGetscript,
	"deletescript": (*conn).cmdDeletescript,
	"renamescript": (*conn).cmdRenamescript,
	"checkscript":  (*conn).cmdCheckscript,
}

var preauthCommands = map[string]bool{
	"capability":   true,
	"starttls":     true,
	"authenticate": true,
	"logout":       true,
	"noop":         true,
}

// Reading.

func (c *conn) xreadByte() byte {
	b, err := c.br.ReadByte()
	if err != nil {
		panic(fmt.Errorf("read: %w (%w)", err, errIO))
	}
	return b
}

func (c *conn) xpeek() byte {
	buf, err := c.br.Peek(1)
	if err != nil {
		panic(fmt.Errorf("read: %w (%w)", err, errIO))
	}
	return buf[0]
}

// xreadAtom reads a command name.
func (c *conn) xreadAtom() string {
	var b []byte
	for {
		x := c.xpeek()
		if !(x >= 'a' && x <= 'z' || x >= 'A' && x <= 'Z') {
			return string(b)
		}
		if len(b) > 32 {
			xbye("command too long")
		}
		b = append(b, c.xreadByte())
	}
}

// xskipLine reads until the end of the line, for recovering from bad commands.
func (c *conn) xskipLine() {
	for n := 0; ; n++ {
		if c.xreadByte() == '\n' {
			return
		}
		if n > maxLineLength {
			xbye("line too long")
		}
	}
}

// xspaces reads optional spaces, returning whether at least one was read.
func (c *conn) xspaces() bool {
	var read bool
	for c.xpeek() == ' ' {
		c.xreadByte()
		read = true
	}
	return read
}

// xend reads the end of the command line.
func (c *conn) xend() {
	c.xspaces()
	b := c.xreadByte()
	if b == '\r' {
		b = c.xreadByte()
	}
	if b != '\n' {
		c.xskipLine()
		xno("", "expected end of line")
	}
}

// xatEnd returns whether the next characters end the line.
func (c *conn) xatEnd() bool {
	c.xspaces()
	b := c.xpeek()
	return b == '\r' || b == '\n'
}

// xstring reads a quoted string or a literal, RFC 5804 section 4.
func (c *conn) xstring() string {
	c.xspaces()
	switch c.xpeek() {
	case '"':
		c.xreadByte()
		var b []byte
		for {
			x := c.xreadByte()
			switch x {
			case '"':
				return string(b)
			case '\\':
				x = c.xreadByte()
				if x != '"' && x != '\\' {
					c.xskipLine()
					xno("", "bad escape in quoted string")
				}
			case '\r', '\n':
				if x == '\r' && c.xpeek() == '\n' {
					c.xreadByte()
				}
				xno("", "unterminated quoted string")
			}
			if len(b) >= maxLineLength {
				xbye("quoted string too long")
			}
			b = append(b, x)
		}
	case '{':
		c.xreadByte()
		var digits []byte
		for {
			x := c.xreadByte()
			if x >= '0' && x <= '9' && len(digits) < 10 {
				digits = append(digits, x)
				continue
			}
			if x == '+' {
				x = c.xreadByte()
			}
			if x != '}' || len(digits) == 0 {
				c.xskipLine()
				xno("", "bad literal")
			}
			break
		}
		if x := c.xreadByte(); x == '\r' {
			if c.xreadByte() != '\n' {
				xbye("bad literal")
			}
		} else if x != '\n' {
			xbye("bad literal")
		}
		size, err := strconv.ParseInt(string(digits), 10, 64)
		if err != nil || size > maxLiteralLength {
			// We can't sensibly continue on this connection, the client is already sending
			// the data.
			xbye("literal too large")
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(c.br, buf); err != nil {
			panic(fmt.Errorf("reading literal: %w (%w)", err, errIO))
		}
		return string(buf)
	}
	c.xskipLine()
	xno("", "expected string")
	panic("not reached")
}

// xnumber reads a number.
func (c *conn) xnumber() int64 {
	c.xspaces()
	var digits []byte
	for {
		x := c.xpeek()
		if x < '0' || x > '9' {
			break
		}
		if len(digits) > 18 {
			c.xskipLine()
			xno("", "number too large")
		}
		digits = append(digits, c.xreadByte())
	}
	if len(digits) == 0 {
		c.xskipLine()
		xno("", "expected number")
	}
	v, err := strconv.ParseInt(string(digits), 10, 64)
	xcheckf(err, "parsing number")
	return v
}

// xname reads a script name, RFC 5804 section 1.6.
func (c *conn) xname() string {
	name := c.xstring()
	if norm.NFC.String(name) != name {
		c.xskipLine()
		xno("", "script name must be in unicode NFC")
	}
	return name
}

// Writing.

func (c *conn) xflush() {
	err := c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	c.log.Check(err, "setting write deadline")
	if err := c.bw.Flush(); err != nil {
		panic(fmt.Errorf("write: %w (%w)", err, errIO))
	}
}

func (c *conn) xwrite(s string) {
	if _, err := c.bw.WriteString(s); err != nil {
		panic(fmt.Errorf("write: %w (%w)", err, errIO))
	}
}

// quote returns s as a quoted string or, if it can't be quoted, a literal.
func quote(s string) string {
	if len(s) <= 1024 && !strings.ContainsAny(s, "\r\n\x00") {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	return fmt.Sprintf("{%d}\r\n%s", len(s), s)
}

// xwriteResponse writes an OK, NO or BYE response and flushes.
func (c *conn) xwriteResponse(status, code, msg string) {
	s := status
	if code != "" {
		s += " (" + code + ")"
	}
	if msg != "" {
		s += " " + quote(msg)
	}
	c.xwrite(s + "\r\n")
	c.xflush()
}

// secretsAllowed returns whether the client may send tokens and app passwords:
// with TLS, or without it from a program on this machine, on a listener that
// doesn't require TLS for passwords either.
func (c *conn) secretsAllowed() bool {
	return c.tls || c.noRequireSTARTTLS && c.localConn
}

func (c *conn) saslMechanisms() []string {
	if !c.tls && !c.noRequireSTARTTLS {
		// Authentication is not allowed before TLS. RFC 5804 section 1.7 allows an
		// empty SASL capability.
		return nil
	}
	l := []string{"SCRAM-SHA-256", "SCRAM-SHA-1", "PLAIN"}
	if c.tls {
		l = append([]string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-1-PLUS"}, l...)
	}
	// The token signs in like a password.
	if c.secretsAllowed() && identity.Enabled() {
		l = append(l, "OAUTHBEARER", "XOAUTH2")
	}
	return l
}

func (c *conn) xwriteCapabilities() {
	c.xwrite(`"IMPLEMENTATION" "mox"` + "\r\n")
	c.xwrite(`"SASL" ` + quote(strings.Join(c.saslMechanisms(), " ")) + "\r\n")
	c.xwrite(`"SIEVE" ` + quote(strings.Join(sieve.Extensions, " ")) + "\r\n")
	if !c.tls && c.baseTLSConfig != nil {
		c.xwrite(`"STARTTLS"` + "\r\n")
	}
	c.xwrite(`"MAXREDIRECTS" "5"` + "\r\n")
	if c.username != "" {
		c.xwrite(`"OWNER" ` + quote(c.username) + "\r\n")
	}
	c.xwrite(`"VERSION" "1.0"` + "\r\n")
}

// Commands.

func (c *conn) cmdCapability() {
	c.xend()
	c.xwriteCapabilities()
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdLogout() {
	c.xend()
	c.xwriteResponse("OK", "", "bye")
	panic(errLogout)
}

func (c *conn) cmdNoop() {
	var tag string
	var hasTag bool
	if !c.xatEnd() {
		tag = c.xstring()
		hasTag = true
	}
	c.xend()
	if hasTag {
		c.xwriteResponse("OK", "TAG "+quote(tag), "done")
	} else {
		c.xwriteResponse("OK", "", "done")
	}
}

func (c *conn) cmdStarttls() {
	c.xend()
	if c.account != nil {
		xno("", "already authenticated")
	}
	if c.tls {
		xno("", "tls already active")
	}
	if c.baseTLSConfig == nil {
		xno("", "starttls not available")
	}

	// Data the client sent after the command is part of the TLS handshake.
	var conn net.Conn = c.conn
	if n := c.br.Buffered(); n > 0 {
		buf := make([]byte, n)
		_, err := io.ReadFull(c.br, buf)
		xcheckf(err, "get buffered data")
		conn = &prefixConn{buf, c.conn}
	}
	c.xwriteResponse("OK", "", "begin tls negotiation")

	tlsConn := tls.Server(conn, c.baseTLSConfig.Clone())
	ctx, cancel := context.WithTimeout(mox.Context, time.Minute)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		panic(fmt.Errorf("tls handshake: %s (%w)", err, errIO))
	}
	cancel()
	cs := tlsConn.ConnectionState()
	version, ciphersuite := moxio.TLSInfo(cs)
	c.log.Debug("tls handshake completed", slog.String("version", version), slog.String("ciphersuite", ciphersuite), slog.String("sni", cs.ServerName))

	c.conn = tlsConn
	c.tls = true
	c.setupIO()

	// Capabilities are sent again after TLS, RFC 5804 section 2.2.
	c.xwriteCapabilities()
	c.xwriteResponse("OK", "", "tls active")
}

// prefixConn returns data that was already buffered before reading from the
// connection.
type prefixConn struct {
	prefix []byte
	net.Conn
}

func (c *prefixConn) Read(buf []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(buf, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(buf)
}

func (c *conn) newLoginAttempt(authMech string) {
	if c.loginAttempt != nil {
		store.LoginAttemptAdd(context.Background(), c.logbg(), *c.loginAttempt)
	}
	var state *tls.ConnectionState
	if tc, ok := c.conn.(*tls.Conn); ok {
		v := tc.ConnectionState()
		state = &v
	}
	localIP, _, _ := net.SplitHostPort(c.conn.LocalAddr().String())
	c.loginAttempt = &store.LoginAttempt{
		RemoteIP: c.remoteIP.String(),
		LocalIP:  localIP,
		TLS:      store.LoginAttemptTLS(state),
		Protocol: "managesieve",
		AuthMech: authMech,
		Result:   store.AuthError, // Replaced on success or known failure.
	}
}

// xreadSASLResponse reads a client response during authentication, a string with
// base64 data, or "*" to abort.
func (c *conn) xreadSASLResponse() []byte {
	s := c.xstring()
	c.xend()
	if s == "*" {
		c.loginAttempt.Result = store.AuthAborted
		xno("", "authentication aborted")
	}
	buf, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		xno("", "bad base64: %v", err)
	}
	return buf
}

func (c *conn) cmdAuthenticate() {
	if c.account != nil {
		c.xskipLine()
		xno("", "already authenticated")
	}

	// For many failed attempts, slow down.
	if c.authFailed > 3 && authFailDelay > 0 {
		mox.Sleep(mox.Context, time.Duration(c.authFailed-3)*authFailDelay)
	}
	c.authFailed++ // Compensated on success.

	mech := strings.ToUpper(c.xstring())
	var initial []byte
	var haveInitial bool
	if !c.xatEnd() {
		s := c.xstring()
		haveInitial = true
		var err error
		if mech == "PLAIN" || mech == "OAUTHBEARER" || mech == "XOAUTH2" {
			// Don't log the password or token.
			c.tr.SetTrace(mlog.LevelTraceauth)
		}
		initial, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			c.xend()
			xno("", "bad base64: %v", err)
		}
	}
	c.xend()
	c.tr.SetTrace(mlog.LevelTrace)

	c.newLoginAttempt(strings.ToLower(mech))
	var missingDerivedSecrets bool
	defer func() {
		if c.loginAttempt.Result == store.AuthSuccess {
			mox.LimiterFailedAuth.Reset(c.remoteIP, time.Now())
		} else if !missingDerivedSecrets {
			c.limitAdd(mox.LimiterFailedAuth, 1)
		}
		store.LoginAttemptAdd(context.Background(), c.logbg(), *c.loginAttempt)
		c.loginAttempt = nil
	}()

	if !slices.Contains(c.saslMechanisms(), mech) {
		if !c.tls && !c.noRequireSTARTTLS {
			xno("ENCRYPT-NEEDED", "tls required for authentication")
		}
		c.loginAttempt.AuthMech = "(unrecognized)"
		xno("", "mechanism not supported")
	}

	var acc *store.Account
	var username string
	var sessionID string // For a sign-in with an identity access token.
	var viaPassword bool // The main password, refused when a second factor is required.
	defer func() {
		if acc != nil {
			err := acc.Close()
			c.log.Check(err, "closing account")
		}
	}()

	switch mech {
	case "PLAIN":
		buf := initial
		if !haveInitial {
			c.xwrite(`""` + "\r\n")
			c.xflush()
			c.tr.SetTrace(mlog.LevelTraceauth)
			buf = c.xreadSASLResponse()
			c.tr.SetTrace(mlog.LevelTrace)
		}
		plain := bytes.Split(buf, []byte{0})
		if len(plain) != 3 {
			xno("", "bad plain auth data, expected 3 nul-separated tokens, got %d", len(plain))
		}
		authz := norm.NFC.String(string(plain[0]))
		username = norm.NFC.String(string(plain[1]))
		password := string(plain[2])
		c.loginAttempt.LoginAddress = username
		if authz != "" && authz != username {
			xno("AUTH-TOO-WEAK", "cannot assume other role")
		}
		var err error
		if store.IsAppPassword(password) {
			if !c.secretsAllowed() {
				xno("ENCRYPT-NEEDED", "tls required for app password")
			}
			var ap store.AppPasswordInfo
			acc, c.loginAttempt.AccountName, ap, err = store.OpenEmailAppPassword(context.TODO(), c.log, username, password, store.AppPasswordMail, c.remoteIP.String())
			if err == nil {
				c.loginAttempt.UserAgent = ap.Name
			}
		} else {
			acc, c.loginAttempt.AccountName, err = store.OpenEmailAuth(c.log, username, password, false)
			viaPassword = true
		}
		if err != nil {
			if errors.Is(err, store.ErrUnknownCredentials) {
				c.loginAttempt.Result = store.AuthBadCredentials
				c.log.Info("authentication failed", slog.String("username", username))
				xno("", "bad credentials")
			}
			xno("", "error")
		}

	case "SCRAM-SHA-256-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1":
		var h func() hash.Hash
		if strings.HasPrefix(mech, "SCRAM-SHA-256") {
			h = sha256.New
		} else {
			h = sha1.New
		}
		var cs *tls.ConnectionState
		if tc, ok := c.conn.(*tls.Conn); ok {
			v := tc.ConnectionState()
			cs = &v
		}
		c0 := initial
		if !haveInitial {
			c.xwrite(`""` + "\r\n")
			c.xflush()
			c0 = c.xreadSASLResponse()
		}
		ss, err := scram.NewServer(h, c0, cs, strings.HasSuffix(mech, "-PLUS"))
		if err != nil {
			c.loginAttempt.Result = store.AuthBadProtocol
			xno("", "scram protocol error: %s", err)
		}
		username = ss.Authentication
		c.loginAttempt.LoginAddress = username
		if ss.Authorization != "" && ss.Authorization != username {
			xno("AUTH-TOO-WEAK", "cannot assume other role")
		}
		acc, c.loginAttempt.AccountName, _, err = store.OpenEmail(c.log, username, false)
		if err != nil {
			if errors.Is(err, store.ErrUnknownCredentials) {
				c.loginAttempt.Result = store.AuthBadCredentials
			}
			xno("", "scram not possible")
		}
		var xscram store.SCRAM
		err = acc.DB.Read(context.TODO(), func(tx *bstore.Tx) error {
			password, err := bstore.QueryTx[store.Password](tx).Get()
			if err != nil {
				return err
			}
			if h().Size() == sha256.Size {
				xscram = password.SCRAMSHA256
			} else {
				xscram = password.SCRAMSHA1
			}
			return nil
		})
		if err == bstore.ErrAbsent || err == nil && (len(xscram.Salt) == 0 || xscram.Iterations == 0 || len(xscram.StoredKey) == 0) {
			missingDerivedSecrets = true
			c.log.Info("scram auth attempt without derived secrets set, save password again to store secrets", slog.String("username", username))
			xno("", "scram not possible")
		}
		xcheckf(err, "fetching credentials")
		s1, err := ss.ServerFirst(xscram.Iterations, xscram.Salt)
		xcheckf(err, "scram first server step")
		c.xwrite(quote(base64.StdEncoding.EncodeToString([]byte(s1))) + "\r\n")
		c.xflush()
		c2 := c.xreadSASLResponse()
		s3, err := ss.FinishKeys(c2, xscram.StoredKey, xscram.ServerKey)
		viaPassword = true
		if err != nil {
			if errors.Is(err, scram.ErrInvalidProof) {
				c.loginAttempt.Result = store.AuthBadCredentials
				c.log.Info("authentication failed", slog.String("username", username))
				xno("", "bad credentials")
			} else if errors.Is(err, scram.ErrChannelBindingsDontMatch) {
				c.loginAttempt.Result = store.AuthBadChannelBinding
				c.log.Warn("bad channel binding during authentication, potential mitm", slog.String("username", username))
				xno("", "channel bindings do not match, potential mitm")
			}
			c.loginAttempt.Result = store.AuthBadProtocol
			xno("", "scram: %s", err)
		}
		defer func() {
			// The server's final message goes with the OK, RFC 5804 section 2.1.
			if c.loginAttempt.Result == store.AuthSuccess {
				c.xwriteResponse("OK", "SASL "+quote(base64.StdEncoding.EncodeToString([]byte(s3))), "authenticated")
			}
		}()

	case "OAUTHBEARER", "XOAUTH2":
		oauthbearer := mech == "OAUTHBEARER"
		buf := initial
		if !haveInitial {
			c.xwrite(`""` + "\r\n")
			c.xflush()
			c.tr.SetTrace(mlog.LevelTraceauth)
			buf = c.xreadSASLResponse()
			c.tr.SetTrace(mlog.LevelTrace)
		}
		var token string
		var err error
		if oauthbearer {
			username, token, err = identity.ParseOAuthBearer(buf)
		} else {
			username, token, err = identity.ParseXOAUTH2(buf)
		}
		if err != nil {
			c.loginAttempt.Result = store.AuthBadProtocol
			xno("", "%s", err)
		}
		username = norm.NFC.String(username)
		c.loginAttempt.LoginAddress = username

		var tok identity.Token
		acc, tok, err = identity.OpenAccount(context.TODO(), c.log, username, token)
		c.loginAttempt.UserAgent = tok.ClientName
		if err != nil {
			if errors.Is(err, identity.ErrInvalidToken) {
				c.loginAttempt.Result = store.AuthBadCredentials
				c.log.Infox("authentication with token failed", err, slog.String("username", username))
				if oauthbearer {
					// The error goes in a challenge, and the client answers with a dummy
					// response before we can fail the command.
					c.xwrite(quote(base64.StdEncoding.EncodeToString([]byte(identity.OAuthBearerError))) + "\r\n")
					c.xflush()
					c.xstring()
					c.xend()
				}
				xno("", "bad credentials")
			}
			xcheckf(err, "checking token")
		}
		if username == "" {
			username = tok.Email
		}
		c.loginAttempt.LoginAddress = username
		c.loginAttempt.AccountName = acc.Name
		sessionID = tok.SessionID
	}

	if accConf, ok := acc.Conf(); !ok {
		xno("", "cannot get account config")
	} else if err := store.LoginRefused(accConf); err != nil {
		c.loginAttempt.Result = store.LoginRefusedResult(err)
		c.log.Info("account login disabled", slog.String("username", username))
		xno("", "%s", err)
	}
	if viaPassword {
		if err := store.PasswordLoginRefused(acc.Name); err != nil {
			c.loginAttempt.Result = store.AuthFactorRequired
			c.log.Info("main password refused, second factor required", slog.String("username", username))
			xno("", "%s", err)
		}
	}

	c.authFailed = 0
	c.loginAttempt.Result = store.AuthSuccess
	c.account = acc
	acc = nil // Don't close.
	c.username = username
	if sessionID != "" {
		conn := c.conn
		log := c.logbg()
		c.stopSessionWatch = identity.WatchSession(log, sessionID, func() {
			c.sessionEnded.Store(true)
			err := conn.SetReadDeadline(time.Now())
			log.Check(err, "setting read deadline to stop connection of ended session")
		})
	}
	c.log.Info("authenticated", slog.String("mech", strings.ToLower(mech)))
	if !strings.HasPrefix(mech, "SCRAM-") {
		c.xwriteResponse("OK", "", "authenticated")
	}
}

func (c *conn) xdbread(fn func(tx *bstore.Tx) error) {
	err := c.account.DB.Read(context.TODO(), fn)
	c.xcheckStore(err)
}

func (c *conn) xdbwrite(fn func(tx *bstore.Tx) error) {
	err := c.account.DB.Write(context.TODO(), fn)
	c.xcheckStore(err)
}

// xcheckStore turns errors from the store into responses with response codes.
func (c *conn) xcheckStore(err error) {
	var serr sieve.Error
	switch {
	case err == nil:
		return
	case errors.Is(err, store.ErrSieveNotFound):
		xno("NONEXISTENT", "no such script")
	case errors.Is(err, store.ErrSieveExists):
		xno("ALREADYEXISTS", "script already exists")
	case errors.Is(err, store.ErrSieveActive):
		xno("ACTIVE", "script is active")
	case errors.Is(err, store.ErrSieveTooLarge):
		xno("QUOTA/MAXSIZE", "script too large, max %d bytes", store.SieveMaxScriptSize)
	case errors.Is(err, store.ErrSieveTooMany):
		xno("QUOTA/MAXSCRIPTS", "too many scripts, max %d", store.SieveMaxScripts)
	case errors.Is(err, store.ErrSieveBadName):
		xno("", "bad script name")
	case errors.As(err, &serr):
		xno("", "%s", serr.Error())
	}
	xcheckf(err, "database transaction")
}

func (c *conn) cmdHavespace() {
	name := c.xname()
	size := c.xnumber()
	c.xend()
	c.xcheckStore(store.SieveCheckName(name))
	c.xdbread(func(tx *bstore.Tx) error {
		_, err := store.SieveScriptGet(tx, name)
		if err != nil && err != store.ErrSieveNotFound {
			return err
		}
		return store.SieveCheck(tx, size, err == nil)
	})
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdPutscript() {
	name := c.xname()
	c.tr.SetTrace(mlog.LevelTracedata)
	content := c.xstring()
	c.tr.SetTrace(mlog.LevelTrace)
	c.xend()
	c.xdbwrite(func(tx *bstore.Tx) error {
		return store.SieveScriptPut(tx, name, content)
	})
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdCheckscript() {
	c.tr.SetTrace(mlog.LevelTracedata)
	content := c.xstring()
	c.tr.SetTrace(mlog.LevelTrace)
	c.xend()
	if len(content) > store.SieveMaxScriptSize {
		c.xcheckStore(store.ErrSieveTooLarge)
	}
	_, err := sieve.Parse(content)
	c.xcheckStore(err)
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdListscripts() {
	c.xend()
	var l []store.SieveScript
	c.xdbread(func(tx *bstore.Tx) error {
		var err error
		l, err = store.SieveScriptList(tx)
		return err
	})
	for _, s := range l {
		line := quote(s.Name)
		if s.Active {
			line += " ACTIVE"
		}
		c.xwrite(line + "\r\n")
	}
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdSetactive() {
	name := c.xstring()
	c.xend()
	c.xdbwrite(func(tx *bstore.Tx) error {
		return store.SieveScriptSetActive(tx, name)
	})
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdGetscript() {
	name := c.xstring()
	c.xend()
	var s store.SieveScript
	c.xdbread(func(tx *bstore.Tx) error {
		var err error
		s, err = store.SieveScriptGet(tx, name)
		return err
	})
	// Always a literal, RFC 5804 section 2.9.
	c.tw.SetTrace(mlog.LevelTracedata)
	c.xwrite(fmt.Sprintf("{%d}\r\n%s\r\n", len(s.Content), s.Content))
	c.xflush()
	c.tw.SetTrace(mlog.LevelTrace)
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdDeletescript() {
	name := c.xstring()
	c.xend()
	c.xdbwrite(func(tx *bstore.Tx) error {
		return store.SieveScriptDelete(tx, name)
	})
	c.xwriteResponse("OK", "", "")
}

func (c *conn) cmdRenamescript() {
	oldName := c.xstring()
	newName := c.xname()
	c.xend()
	c.xdbwrite(func(tx *bstore.Tx) error {
		return store.SieveScriptRename(tx, oldName, newName)
	})
	c.xwriteResponse("OK", "", "")
}

// limitAdd adds n for the client's IP to limiter l. An IP passed on by a trusted
// proxy is never exempt from limits, unlike the loopback IP of a proxy connecting
// for itself can be.
func (c *conn) limitAdd(l *ratelimit.Limiter, n int64) bool {
	if c.proxied {
		return l.AddProxied(c.remoteIP, time.Now(), n)
	}
	return l.Add(c.remoteIP, time.Now(), n)
}

// limitCanAdd returns whether n can be added for the client's IP to limiter l, see limitAdd.
func (c *conn) limitCanAdd(l *ratelimit.Limiter, n int64) bool {
	if c.proxied {
		return l.CanAddProxied(c.remoteIP, time.Now(), n)
	}
	return l.CanAdd(c.remoteIP, time.Now(), n)
}

// remoteAddr returns the address of the client for logging, with the address of
// the proxy it came through, if any.
func (c *conn) remoteAddr() string {
	if c.proxied {
		return fmt.Sprintf("%s (via proxy %s)", c.remoteIP, c.conn.RemoteAddr())
	}
	return c.conn.RemoteAddr().String()
}
