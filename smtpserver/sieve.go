package smtpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/mail"
	"net/textproto"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"xmjl.nl/bstore"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/sieve"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// Sieve scripts of an account run for accepted incoming messages, after junk
// analysis and before the message is stored, so filtering decides where the
// message lands and nothing is announced for a mailbox it never reaches. A
// failing script never loses a message: it is delivered as if there were no
// script, and the account gets a notice.

// Limits for messages a script sends.
const (
	// Redirects of messages that already passed this many hops are refused, the
	// message is kept instead. Stops forwarding loops between mailboxes.
	sieveMaxHops = 25

	// Bounds for the vacation :days parameter, as other Sieve implementations use.
	sieveVacationMinDays = 1
	sieveVacationMaxDays = 60
	sieveVacationDefault = 7
)

var metricSieve = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "mox_smtpserver_sieve_total",
		Help: "Incoming messages handled by a Sieve script. Known values: store, discard, reject, redirect, vacation, vacationskip, redirectloop, sendlimit, problem.",
	},
	[]string{
		"result",
	},
)

// sieveTx holds the details of the SMTP transaction needed for running a script.
type sieveTx struct {
	mailFrom   smtp.Path // Zero for the null sender.
	rcptTo     smtp.Path // As used in the SMTP transaction.
	has8bit    bool
	smtputf8   bool
	requireTLS *bool
	recvHdr    string // Received header of this hop, kept when redirecting.
	dataFile   *os.File
}

// sieveResult is the outcome of delivering with a script.
type sieveResult struct {
	handled      bool   // False if the account has no active script.
	reject       bool   // Refuse the message.
	rejectReason string // For reject.
	mailboxes    []string
	err          error // Delivery error, e.g. over quota.

	// Messages to queue after the account lock is released.
	outgoing []sieveOutgoing
}

type sieveOutgoing struct {
	kind      string // "redirect" or "vacation", for logging.
	sender    smtp.Path
	recipient smtp.Path
	prefix    []byte // Prefix to the message file. For vacation, the whole message.
	size      int64  // Total size, including prefix.
	messageID string
	subject   string
	ownFile   bool // Message is entirely in prefix, no data file.
}

// sieveDeliver runs the account's active script and stores the message as the
// script says. Must be called with the account write lock held.
func sieveDeliver(ctx context.Context, log mlog.Log, a *analysis, st sieveTx) (r sieveResult) {
	acc := a.d.acc
	var script *store.SieveScript
	var compiled *sieve.Script
	err := acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		var err error
		script, compiled, err = store.SieveActive(tx)
		return err
	})
	if script == nil && err == nil {
		return sieveResult{}
	}
	r.handled = true

	defaultMailbox := a.d.destination.Mailbox
	if defaultMailbox == "" {
		defaultMailbox = "Inbox"
	}

	// Problems are collected, logged and reported to the account owner once
	// the message is safely stored.
	var problems []string
	problem := func(format string, args ...any) {
		s := fmt.Sprintf(format, args...)
		log.Info("sieve: "+s, slog.String("script", sieveScriptName(script)))
		problems = append(problems, s)
	}

	var res sieve.Result
	if err != nil {
		problem("script cannot be used: %v", err)
		res = sieve.Result{FileInto: []sieve.FileInto{{Keep: true}}}
	} else {
		var ok bool
		res, ok = sieveRun(log, compiled, a, st, problem)
		if !ok {
			res = sieve.Result{FileInto: []sieve.FileInto{{Keep: true}}}
		}
	}

	if res.Reject {
		metricSieve.WithLabelValues("reject").Inc()
		return sieveResult{handled: true, reject: true, rejectReason: res.RejectReason}
	}

	// Redirects, refusing those that would loop or go over the sending limits.
	var keepNeeded bool
	redirects, refused := sieveRedirects(ctx, log, a, st, res.Redirects, problem)
	if refused {
		keepNeeded = true
	}
	r.outgoing = append(r.outgoing, redirects...)

	if res.Vacation != nil {
		if om, ok := sieveVacation(ctx, log, a, st, res.Vacation, problem); ok {
			r.outgoing = append(r.outgoing, om)
		}
	}

	// Resolve mailboxes to store in. Problems with a mailbox store the message in the
	// default mailbox instead.
	type target struct {
		mailbox  string
		flags    store.Flags
		keywords []string
	}
	var targets []target
	add := func(mailbox string, flags []string) {
		for _, t := range targets {
			if t.mailbox == mailbox {
				return
			}
		}
		f, kw, err := store.ParseFlagsKeywords(flags)
		if err != nil {
			problem("bad flags %q, storing without: %v", flags, err)
			f, kw = store.Flags{}, nil
		}
		targets = append(targets, target{mailbox, f, kw})
	}
	for _, fi := range res.FileInto {
		if fi.Keep {
			add(defaultMailbox, fi.Flags)
			continue
		}
		name, _, err := config.CheckMailboxName(fi.Mailbox, true)
		if err != nil {
			problem("bad mailbox name %q, storing in %s: %v", fi.Mailbox, defaultMailbox, err)
			add(defaultMailbox, fi.Flags)
			continue
		}
		if !fi.Create && !sieveMailboxExists(ctx, log, acc, name) {
			problem("mailbox %q does not exist, storing in %s", name, defaultMailbox)
			add(defaultMailbox, fi.Flags)
			continue
		}
		add(name, fi.Flags)
	}
	if keepNeeded && len(targets) == 0 {
		add(defaultMailbox, nil)
	}

	// Store a copy in each mailbox. The analysis message is the template, we keep it
	// unmodified for further copies.
	orig := *a.d.m
	for i, t := range targets {
		m := orig
		m.Keywords = slices.Clone(t.keywords)
		// Flags from the script are added to those set during analysis, e.g. for
		// processed reports.
		m.Flags = m.Flags.Set(t.flags, t.flags)
		if err := acc.DeliverMailbox(log, t.mailbox, "", &m, st.dataFile); err != nil {
			if i == 0 {
				// Like regular delivery: nothing stored yet, let the caller report the
				// error to the sender.
				r.err = err
				return r
			}
			problem("storing in mailbox %q: %v", t.mailbox, err)
			continue
		}
		if i == 0 {
			*a.d.m = m
		}
		r.mailboxes = append(r.mailboxes, t.mailbox)
	}
	if len(targets) == 0 {
		metricSieve.WithLabelValues("discard").Inc()
		log.Info("sieve: message discarded by script", slog.String("script", sieveScriptName(script)))
	} else {
		metricSieve.WithLabelValues("store").Inc()
	}

	if len(problems) > 0 {
		metricSieve.WithLabelValues("problem").Inc()
		sieveNotify(ctx, log, acc, script, st, a, problems)
	}
	return r
}

func sieveScriptName(s *store.SieveScript) string {
	if s == nil {
		return ""
	}
	return s.Name
}

// sieveRun runs the script, turning panics into a failure, so a bug never causes
// a message to be lost.
func sieveRun(log mlog.Log, script *sieve.Script, a *analysis, st sieveTx, problem func(format string, args ...any)) (res sieve.Result, ok bool) {
	defer func() {
		if x := recover(); x != nil {
			log.Error("sieve: unhandled panic running script", slog.Any("err", x))
			debug.PrintStack()
			problem("internal error running script")
			ok = false
		}
	}()

	msg, err := newSieveMessage(log, a.d.m.MsgPrefix, st.dataFile, a.d.m.Size)
	if err != nil {
		problem("parsing message: %v", err)
		return sieve.Result{}, false
	}
	var envFrom string
	if !st.mailFrom.IsZero() {
		envFrom = st.mailFrom.XString(true)
	}
	in := sieve.Input{
		Message:      msg,
		EnvelopeFrom: envFrom,
		EnvelopeTo:   st.rcptTo.XString(true),
		Now:          time.Now(),
		MailboxExists: func(name string) bool {
			if n, _, err := config.CheckMailboxName(name, true); err == nil {
				return sieveMailboxExists(context.Background(), log, a.d.acc, n)
			}
			return false
		},
		WordDecoder: &sieveWordDecoder,
	}
	res, err = script.Run(in)
	if err != nil {
		problem("running script: %v", err)
		return sieve.Result{}, false
	}
	return res, true
}

func sieveMailboxExists(ctx context.Context, log mlog.Log, acc *store.Account, name string) bool {
	var exists bool
	err := acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		mb, err := acc.MailboxFind(tx, name)
		exists = mb != nil
		return err
	})
	log.Check(err, "sieve: looking up mailbox")
	return exists
}

var sieveWordDecoder = mime.WordDecoder{
	CharsetReader: func(charset string, r io.Reader) (io.Reader, error) {
		return message.DecodeReader(charset, r), nil
	},
}

// sieveMessage gives a script access to the incoming message.
type sieveMessage struct {
	log    mlog.Log
	header textproto.MIMEHeader
	part   message.Part
	size   int64
	walked bool
}

func newSieveMessage(log mlog.Log, prefix []byte, dataFile *os.File, size int64) (*sieveMessage, error) {
	mr := store.FileMsgReader(prefix, dataFile) // Not closed, would close dataFile.
	p, err := message.Parse(log.Logger, false, mr)
	if err != nil {
		log.Debugx("parsing message for sieve, continuing", err)
	}
	h, err := p.Header()
	if err != nil {
		return nil, fmt.Errorf("parsing header: %v", err)
	}
	return &sieveMessage{log: log, header: h, part: p, size: size}, nil
}

func (m *sieveMessage) Header(name string) []string {
	return m.header.Values(name)
}

func (m *sieveMessage) Size() int64 {
	return m.size
}

// Body tests read at most this many bytes, larger bodies are truncated.
const sieveMaxBody = 1024 * 1024

func (m *sieveMessage) Body(transform string, types []string) ([]string, error) {
	if transform == "raw" {
		buf, err := io.ReadAll(io.LimitReader(m.part.RawReader(), sieveMaxBody))
		return []string{string(buf)}, err
	}
	if transform == "text" {
		types = []string{"text"}
	}
	if !m.walked {
		if err := m.part.Walk(m.log.Logger, nil); err != nil {
			m.log.Debugx("walking message for sieve body test, continuing", err)
		}
		m.walked = true
	}
	var l []string
	var total int
	var walk func(p *message.Part) error
	walk = func(p *message.Part) error {
		if p.Message != nil {
			return walk(p.Message)
		}
		if len(p.Parts) > 0 {
			for i := range p.Parts {
				if err := walk(&p.Parts[i]); err != nil {
					return err
				}
			}
			return nil
		}
		mt, st := strings.ToLower(p.MediaType), strings.ToLower(p.MediaSubType)
		if mt == "" {
			mt, st = "text", "plain"
		}
		if !sieveContentTypeMatch(mt, st, types) || total >= sieveMaxBody {
			return nil
		}
		buf, err := io.ReadAll(io.LimitReader(p.ReaderUTF8OrBinary(), int64(sieveMaxBody-total)))
		if err != nil {
			return err
		}
		total += len(buf)
		l = append(l, string(buf))
		return nil
	}
	err := walk(&m.part)
	return l, err
}

// sieveContentTypeMatch matches a media type against "type", "type/subtype" or ""
// (any), RFC 5173 section 5.2.
func sieveContentTypeMatch(mt, st string, types []string) bool {
	for _, t := range types {
		t = strings.ToLower(t)
		if t == "" {
			return true
		}
		a, b, hasSub := strings.Cut(t, "/")
		if a == mt && (!hasSub || b == st) {
			return true
		}
	}
	return false
}

// sieveHops returns the number of Received headers, the number of hops the
// message has passed, and whether addr is already in a Delivered-To header.
func sieveHops(log mlog.Log, prefix []byte, dataFile *os.File, addr string) (int, bool) {
	m, err := newSieveMessage(log, prefix, dataFile, 0)
	if err != nil {
		return 0, false
	}
	var delivered bool
	for _, v := range m.header.Values("Delivered-To") {
		if strings.EqualFold(strings.TrimSpace(v), addr) {
			delivered = true
		}
	}
	return len(m.header.Values("Received")), delivered
}

// sieveRedirects prepares redirects for queueing. The message is sent as it came
// in, with a Delivered-To and Received header for this hop, which other
// mail servers (and we) use for loop detection. The envelope sender is the
// recipient's own address, so SPF checks at the next hop pass for our domain and
// bounces come to the account. Returns whether any redirect was refused.
func sieveRedirects(ctx context.Context, log mlog.Log, a *analysis, st sieveTx, addrs []string, problem func(format string, args ...any)) (l []sieveOutgoing, refused bool) {
	if len(addrs) == 0 {
		return nil, false
	}

	var rcpts []smtp.Path
	for _, s := range addrs {
		addr, err := smtp.ParseAddress(s)
		if err != nil {
			problem("bad redirect address %q: %v", s, err)
			refused = true
			continue
		}
		hops, looped := sieveHops(log, a.d.m.MsgPrefix, st.dataFile, addr.String())
		if looped || hops >= sieveMaxHops {
			metricSieve.WithLabelValues("redirectloop").Inc()
			problem("not redirecting to %s, message looped (%d hops)", addr, hops)
			refused = true
			continue
		}
		rcpts = append(rcpts, addr.Path())
	}
	if len(rcpts) == 0 {
		return nil, refused
	}

	if !sieveSendAllowed(ctx, log, a, rcpts, problem) {
		return nil, true
	}

	dataSize := a.d.m.Size - int64(len(a.d.m.MsgPrefix))
	prefix := []byte("Delivered-To: " + st.rcptTo.XString(st.smtputf8) + "\r\n" + st.recvHdr)
	var messageID, subject string
	if m, err := newSieveMessage(log, nil, st.dataFile, 0); err == nil {
		messageID = m.header.Get("Message-Id")
		subject = m.header.Get("Subject")
	}
	for _, rcpt := range rcpts {
		l = append(l, sieveOutgoing{
			kind:      "redirect",
			sender:    a.d.deliverTo,
			recipient: rcpt,
			prefix:    prefix,
			size:      int64(len(prefix)) + dataSize,
			messageID: messageID,
			subject:   subject,
		})
	}
	return l, refused
}

// sieveSendAllowed checks the account's sending limits for messages sent by a
// script, the same limits as for messages the account submits.
func sieveSendAllowed(ctx context.Context, log mlog.Log, a *analysis, rcpts []smtp.Path, problem func(format string, args ...any)) bool {
	var ok bool
	err := a.d.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		msglimit, rcptlimit, err := a.d.acc.SendLimitReached(tx, rcpts)
		if err != nil {
			return err
		}
		if msglimit >= 0 {
			problem("not sending, limit of %d messages per day reached", msglimit)
		} else if rcptlimit >= 0 {
			problem("not sending, limit of %d first-time recipients per day reached", rcptlimit)
		} else {
			ok = true
		}
		return nil
	})
	if err != nil {
		problem("checking sending limits: %v", err)
		return false
	}
	if !ok {
		metricSieve.WithLabelValues("sendlimit").Inc()
	}
	return ok
}

// sieveOwnAddress returns whether addr is an address of the account.
func sieveOwnAddress(acc *store.Account, addr smtp.Address) bool {
	accName, _, _, _, err := mox.LookupAddress(addr.Localpart, addr.Domain, false, false, false)
	return err == nil && accName == acc.Name
}

// sieveVacation decides whether to send an automatic reply, RFC 5230, and
// composes it. Replies go to the envelope sender, are not sent to automatic
// messages, mailing lists or our own addresses, and at most once per sender
// per period.
func sieveVacation(ctx context.Context, log mlog.Log, a *analysis, st sieveTx, v *sieve.Vacation, problem func(format string, args ...any)) (om sieveOutgoing, ok bool) {
	skip := func(reason string) (sieveOutgoing, bool) {
		log.Debug("sieve: not sending vacation reply", slog.String("reason", reason))
		metricSieve.WithLabelValues("vacationskip").Inc()
		return sieveOutgoing{}, false
	}

	acc := a.d.acc
	if st.mailFrom.IsZero() {
		return skip("null sender")
	}
	sender := smtp.Address{Localpart: st.mailFrom.Localpart, Domain: st.mailFrom.IPDomain.Domain}
	if sender.Domain.IsZero() {
		return skip("sender without domain")
	}
	if sieveOwnAddress(acc, sender) {
		return skip("own address")
	}
	// Addresses that are used for automated messages, RFC 5230 section 4.6.
	lp := strings.ToLower(string(sender.Localpart))
	if lp == "mailer-daemon" || lp == "listserv" || lp == "majordomo" || strings.HasPrefix(lp, "owner-") || strings.HasSuffix(lp, "-request") {
		return skip("automated sender address")
	}

	m, err := newSieveMessage(log, a.d.m.MsgPrefix, st.dataFile, a.d.m.Size)
	if err != nil {
		return skip("parsing message")
	}
	h := m.header
	if s := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); s != "" && s != "no" {
		return skip("auto-submitted")
	}
	if h.Get("List-Id") != "" || h.Get("List-Unsubscribe") != "" {
		return skip("mailing list")
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk":
		return skip("precedence")
	}

	// Only reply if the message was sent to one of our addresses, not when we are
	// in Bcc of a list-like message, RFC 5230 section 4.5.
	extra := map[string]bool{}
	for _, s := range v.Addresses {
		extra[strings.ToLower(s)] = true
	}
	var addressed bool
	for _, hdr := range []string{"To", "Cc", "Bcc", "Resent-To", "Resent-Cc", "Resent-Bcc"} {
		for _, hv := range h.Values(hdr) {
			p := mail.AddressParser{WordDecoder: &sieveWordDecoder}
			addrs, err := p.ParseList(hv)
			if err != nil {
				continue
			}
			for _, ma := range addrs {
				if extra[strings.ToLower(ma.Address)] {
					addressed = true
				} else if addr, err := smtp.ParseAddress(ma.Address); err == nil && sieveOwnAddress(acc, addr) {
					addressed = true
				}
			}
		}
	}
	if !addressed {
		return skip("not addressed to us")
	}

	days := v.Days
	if days == 0 {
		days = sieveVacationDefault
	}
	days = max(sieveVacationMinDays, min(sieveVacationMaxDays, days))

	handle := v.Handle
	if handle == "" {
		// Derived from the reply, so a changed reply goes out again, RFC 5230 section 4.2.
		hash := sha256.Sum256([]byte(fmt.Sprintf("%s\n%s\n%v\n%s", v.Subject, v.From, v.Mime, v.Reason)))
		handle = base64.RawURLEncoding.EncodeToString(hash[:12])
	}

	// The From address must be ours, we sign it with DKIM.
	from := a.d.deliverTo
	if v.From != "" {
		if addr, err := smtp.ParseAddress(sieveAddressOnly(v.From)); err == nil && sieveOwnAddress(acc, addr) {
			from = addr.Path()
		} else {
			problem("vacation :from %q is not an address of the account, using %s", v.From, from.XString(true))
		}
	}

	rcpts := []smtp.Path{st.mailFrom}
	if !sieveSendAllowed(ctx, log, a, rcpts, problem) {
		return sieveOutgoing{}, false
	}

	var send bool
	err = acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		var err error
		send, err = store.SieveVacationCheck(tx, handle+"\n"+strings.ToLower(sender.String()), time.Duration(days)*24*time.Hour)
		return err
	})
	if err != nil {
		problem("checking earlier vacation replies: %v", err)
		return sieveOutgoing{}, false
	}
	if !send {
		return skip("already replied in period")
	}

	subject := v.Subject
	if subject == "" {
		subject = "Auto: " + sieveDecodeHeader(h.Get("Subject"))
	}
	msgID := mox.MessageIDGen(st.smtputf8)
	buf, err := sieveComposeVacation(log, from, st.mailFrom, subject, msgID, h.Get("Message-Id"), h.Get("References"), v, st.smtputf8)
	if err != nil {
		problem("composing vacation reply: %v", err)
		return sieveOutgoing{}, false
	}
	dkimHeaders, err := mox.DKIMSign(ctx, log, from, st.smtputf8, buf)
	if err != nil {
		log.Errorx("sieve: dkim signing vacation reply, sending without", err)
	}
	buf = append([]byte(dkimHeaders), buf...)

	metricSieve.WithLabelValues("vacation").Inc()
	return sieveOutgoing{
		kind: "vacation",
		// Null sender, so a reply to the reply never comes back to us, RFC 5230 section 5.
		sender:    smtp.Path{},
		recipient: st.mailFrom,
		prefix:    buf,
		size:      int64(len(buf)),
		messageID: "<" + msgID + ">",
		subject:   subject,
		ownFile:   true,
	}, true
}

func sieveAddressOnly(s string) string {
	if i := strings.LastIndexByte(s, '<'); i >= 0 {
		return strings.TrimSuffix(strings.TrimSpace(s[i+1:]), ">")
	}
	return strings.TrimSpace(s)
}

func sieveDecodeHeader(s string) string {
	if v, err := sieveWordDecoder.DecodeHeader(s); err == nil {
		return v
	}
	return s
}

// sieveComposeVacation composes the reply, RFC 5230 section 5 and RFC 3834.
func sieveComposeVacation(log mlog.Log, from, to smtp.Path, subject, msgID, inReplyTo, references string, v *sieve.Vacation, smtputf8 bool) (rbuf []byte, rerr error) {
	var b bytes.Buffer
	xc := message.NewComposer(&b, 1024*1024, smtputf8)
	defer func() {
		x := recover()
		if x == nil {
			return
		}
		if err, ok := x.(error); ok && errors.Is(err, message.ErrCompose) {
			rerr = err
			return
		}
		panic(x)
	}()

	xc.HeaderAddrs("From", []message.NameAddress{{Address: smtp.Address{Localpart: from.Localpart, Domain: from.IPDomain.Domain}}})
	xc.HeaderAddrs("To", []message.NameAddress{{Address: smtp.Address{Localpart: to.Localpart, Domain: to.IPDomain.Domain}}})
	xc.Subject(subject)
	xc.Header("Date", time.Now().Format(message.RFC5322Z))
	xc.Header("Message-Id", "<"+msgID+">")
	if inReplyTo != "" {
		xc.Header("In-Reply-To", inReplyTo)
		refs := strings.TrimSpace(references + " " + inReplyTo)
		xc.Header("References", refs)
	}
	xc.Header("Auto-Submitted", "auto-replied")
	xc.Header("MIME-Version", "1.0")
	if v.Mime {
		// The reason is a MIME entity with its own headers.
		reason := strings.ReplaceAll(strings.ReplaceAll(v.Reason, "\r\n", "\n"), "\n", "\r\n")
		if !strings.HasSuffix(reason, "\r\n") {
			reason += "\r\n"
		}
		xc.Write([]byte(reason))
	} else {
		body, ct, cte := xc.TextPart("plain", strings.ReplaceAll(v.Reason, "\r\n", "\n"))
		xc.Header("Content-Type", ct)
		xc.Header("Content-Transfer-Encoding", cte)
		xc.Line()
		xc.Write(body)
	}
	xc.Flush()
	return b.Bytes(), nil
}

// sieveQueue adds messages from a script to the queue, and registers them as
// outgoing messages of the account, so they count towards its sending limits.
func sieveQueue(ctx context.Context, baseLog mlog.Log, acc *store.Account, st sieveTx, l []sieveOutgoing) {
	for _, om := range l {
		log := baseLog.With(slog.String("kind", om.kind), slog.Any("recipient", om.recipient))
		var reqTLS *bool
		if om.kind == "redirect" {
			// Keep REQUIRETLS for the next hop, RFC 8689 section 5.
			reqTLS = st.requireTLS
		}
		qm := queue.MakeMsg(om.sender, om.recipient, om.kind == "redirect" && st.has8bit, st.smtputf8, om.size, om.messageID, om.prefix, reqTLS, time.Now(), om.subject)
		if om.ownFile {
			qm.MsgPrefix = nil
			f, err := store.CreateMessageTemp(log, "sieve-vacation")
			if err != nil {
				log.Errorx("sieve: creating temp file for vacation reply", err)
				continue
			}
			if _, err := f.Write(om.prefix); err != nil {
				log.Errorx("sieve: writing vacation reply", err)
				store.CloseRemoveTempFile(log, f, "sieve vacation")
				continue
			}
			err = queue.Add(ctx, log, acc.Name, f, qm)
			store.CloseRemoveTempFile(log, f, "sieve vacation")
			if err != nil {
				log.Errorx("sieve: queueing vacation reply", err)
				continue
			}
		} else if err := queue.Add(ctx, log, acc.Name, st.dataFile, qm); err != nil {
			log.Errorx("sieve: queueing redirect", err)
			continue
		}
		log.Info("sieve: message queued")
		metricSieve.WithLabelValues(om.kind).Inc()

		err := acc.DB.Write(ctx, func(tx *bstore.Tx) error {
			return tx.Insert(&store.Outgoing{Recipient: om.recipient.XString(true)})
		})
		log.Check(err, "sieve: adding outgoing message")
	}
}

// sieveNotify delivers a message about problems with the script to the
// account's inbox, at most once per day per script. Must be called with the
// account write lock held.
func sieveNotify(ctx context.Context, log mlog.Log, acc *store.Account, script *store.SieveScript, st sieveTx, a *analysis, problems []string) {
	if script == nil {
		return
	}
	var send bool
	err := acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		s := store.SieveScript{ID: script.ID}
		if err := tx.Get(&s); err != nil {
			return err
		}
		if time.Since(s.ErrorNotified) < 24*time.Hour {
			return nil
		}
		s.ErrorNotified = time.Now()
		send = true
		return tx.Update(&s)
	})
	if err != nil {
		log.Errorx("sieve: recording problem notice", err)
		return
	}
	if !send {
		return
	}

	text := fmt.Sprintf("Your Sieve filter script %q had a problem with an incoming message.\nWhere the script could not be followed, the message was delivered to your inbox.\n\n", script.Name)
	for _, p := range problems {
		text += "- " + p + "\n"
	}
	if m, err := newSieveMessage(log, a.d.m.MsgPrefix, st.dataFile, 0); err == nil {
		text += "\nMessage:\n"
		for _, k := range []string{"From", "Subject", "Date", "Message-Id"} {
			if v := m.header.Get(k); v != "" {
				text += k + ": " + sieveDecodeHeader(v) + "\n"
			}
		}
	}
	text += "\nYou will get at most one such message per day.\n"
	rcptTo := st.rcptTo

	from := smtp.Path{Localpart: "postmaster", IPDomain: dns.IPDomain{Domain: mox.Conf.Static.HostnameDomain}}
	var b bytes.Buffer
	err = func() (rerr error) {
		xc := message.NewComposer(&b, 1024*1024, false)
		defer func() {
			x := recover()
			if x == nil {
				return
			}
			if err, ok := x.(error); ok && errors.Is(err, message.ErrCompose) {
				rerr = err
				return
			}
			panic(x)
		}()
		xc.HeaderAddrs("From", []message.NameAddress{{DisplayName: "Mail Delivery System", Address: smtp.Address{Localpart: from.Localpart, Domain: from.IPDomain.Domain}}})
		xc.HeaderAddrs("To", []message.NameAddress{{Address: smtp.Address{Localpart: rcptTo.Localpart, Domain: rcptTo.IPDomain.Domain}}})
		xc.Subject("Problem with your Sieve filter script")
		xc.Header("Date", time.Now().Format(message.RFC5322Z))
		xc.Header("Message-Id", "<"+mox.MessageIDGen(false)+">")
		xc.Header("Auto-Submitted", "auto-generated")
		xc.Header("MIME-Version", "1.0")
		body, ct, cte := xc.TextPart("plain", text)
		xc.Header("Content-Type", ct)
		xc.Header("Content-Transfer-Encoding", cte)
		xc.Line()
		xc.Write(body)
		xc.Flush()
		return nil
	}()
	if err != nil {
		log.Errorx("sieve: composing problem notice", err)
		return
	}

	f, err := store.CreateMessageTemp(log, "sieve-notice")
	if err != nil {
		log.Errorx("sieve: creating temp file for problem notice", err)
		return
	}
	defer store.CloseRemoveTempFile(log, f, "sieve notice")
	if _, err := f.Write(b.Bytes()); err != nil {
		log.Errorx("sieve: writing problem notice", err)
		return
	}
	m := store.Message{Received: time.Now(), Size: int64(b.Len()), MsgPrefix: []byte{}}
	err = acc.DeliverMailbox(log, "Inbox", "", &m, f)
	log.Check(err, "sieve: delivering problem notice")
}
