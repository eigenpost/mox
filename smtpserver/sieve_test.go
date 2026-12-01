package smtpserver

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/smtpclient"
	"github.com/mjl-/mox/store"
)

func TestSieve(t *testing.T) {
	resolver := dns.MockResolver{
		A: map[string][]string{
			"example.org.": {"127.0.0.10"}, // For mx check.
		},
		PTR: map[string][]string{
			"127.0.0.10": {"example.org."},
		},
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtpserversieve/mox.conf"), resolver)
	defer ts.close()

	nscript := 0
	setScript := func(script string) {
		t.Helper()
		nscript++
		name := fmt.Sprintf("script%d", nscript)
		err := ts.acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			if err := store.SieveScriptPut(tx, name, script); err != nil {
				return err
			}
			return store.SieveScriptSetActive(tx, name)
		})
		tcheck(t, err, "set script")
	}

	makeMsg := func(headers, subject string) string {
		return strings.ReplaceAll(fmt.Sprintf(`From: <alice@example.org>
To: <mjl@mox.example>
Subject: %s
Message-Id: <%s@example.org>
%s
test email
`, subject, strings.ReplaceAll(subject, " ", "-"), headers), "\n", "\r\n")
	}

	deliver := func(mailFrom, msg string, expErr *smtpclient.Error) {
		t.Helper()
		ts.run(func(client *smtpclient.Client) {
			t.Helper()
			err := client.Deliver(ctxbg, mailFrom, "mjl@mox.example", int64(len(msg)), strings.NewReader(msg), false, false, false)
			ts.smtpErr(err, expErr)
		})
	}

	count := func(mailbox string) int {
		t.Helper()
		mb, err := bstore.QueryDB[store.Mailbox](ctxbg, ts.acc.DB).FilterNonzero(store.Mailbox{Name: mailbox}).FilterEqual("Expunged", false).Get()
		if err == bstore.ErrAbsent {
			return 0
		}
		tcheck(t, err, "get mailbox")
		n, err := bstore.QueryDB[store.Message](ctxbg, ts.acc.DB).FilterNonzero(store.Message{MailboxID: mb.ID}).FilterEqual("Expunged", false).Count()
		tcheck(t, err, "count messages")
		return n
	}

	last := func(mailbox string) store.Message {
		t.Helper()
		mb, err := bstore.QueryDB[store.Mailbox](ctxbg, ts.acc.DB).FilterNonzero(store.Mailbox{Name: mailbox}).FilterEqual("Expunged", false).Get()
		tcheck(t, err, "get mailbox")
		m, err := bstore.QueryDB[store.Message](ctxbg, ts.acc.DB).FilterNonzero(store.Message{MailboxID: mb.ID}).FilterEqual("Expunged", false).SortDesc("ID").Limit(1).Get()
		tcheck(t, err, "get message")
		return m
	}

	queued := func() []queue.Msg {
		t.Helper()
		l, err := queue.List(ctxbg, queue.Filter{}, queue.Sort{})
		tcheck(t, err, "list queue")
		return l
	}

	type counts struct{ inbox, shopping, ruleset, queue int }
	expect := func(exp counts) {
		t.Helper()
		got := counts{count("Inbox"), count("Shopping"), count("Ruleset"), len(queued())}
		if got != exp {
			t.Fatalf("got %+v, expected %+v", got, exp)
		}
	}

	from := "alice@example.org"

	// Without a script, rulesets apply.
	deliver(from, makeMsg("", "ruleset 1"), nil)
	expect(counts{0, 0, 1, 0})

	// With a script, rulesets don't apply: implicit keep stores in the inbox.
	setScript(`# nothing`)
	deliver(from, makeMsg("", "ruleset 2"), nil)
	expect(counts{1, 0, 1, 0})

	// Fileinto a mailbox that doesn't exist, without :create: stored in the inbox,
	// and a notice is delivered to the inbox.
	setScript(`require "fileinto"; fileinto "Shopping";`)
	deliver(from, makeMsg("", "order 1"), nil)
	expect(counts{3, 0, 1, 0})
	if m := last("Inbox"); !strings.Contains(*m.Preview, "Shopping") {
		t.Fatalf("expected notice about missing mailbox, got preview %q", *m.Preview)
	}
	// Only one notice per day per script.
	deliver(from, makeMsg("", "order 2"), nil)
	expect(counts{4, 0, 1, 0})

	// Fileinto with :create, and flags.
	setScript(`require ["fileinto", "mailbox", "imap4flags"];
if header :contains "subject" "order" { addflag ["\\Seen", "$shop"]; fileinto :create "Shopping"; }`)
	deliver(from, makeMsg("", "order 3"), nil)
	expect(counts{4, 1, 1, 0})
	m := last("Shopping")
	if !m.Seen || len(m.Keywords) != 1 || m.Keywords[0] != "$shop" {
		t.Fatalf("flags not set, got seen %v, keywords %v", m.Seen, m.Keywords)
	}
	// Not matching, implicit keep.
	deliver(from, makeMsg("", "other"), nil)
	expect(counts{5, 1, 1, 0})

	// Fileinto existing mailbox, with copy.
	setScript(`require ["fileinto", "copy"]; fileinto :copy "Shopping";`)
	deliver(from, makeMsg("", "order 4"), nil)
	expect(counts{6, 2, 1, 0})

	// Discard.
	setScript(`discard;`)
	deliver(from, makeMsg("", "spam"), nil)
	expect(counts{6, 2, 1, 0})

	// Reject, refused during SMTP.
	setScript(`require "reject"; reject "not here";`)
	deliver(from, makeMsg("", "rejected"), &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	expect(counts{6, 2, 1, 0})

	// Runtime error: stored in inbox, with a notice.
	setScript(`require "reject"; keep; reject "x";`)
	deliver(from, makeMsg("", "runtime error"), nil)
	expect(counts{8, 2, 1, 0})

	// A stored script that no longer compiles: stored in inbox, with a notice.
	err := ts.acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		if err := store.SieveScriptSetActive(tx, ""); err != nil {
			return err
		}
		return tx.Insert(&store.SieveScript{Name: "broken", Content: "bogus;", Active: true})
	})
	tcheck(t, err, "insert broken script")
	deliver(from, makeMsg("", "broken script"), nil)
	expect(counts{10, 2, 1, 0})
	err = ts.acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		return store.SieveScriptSetActive(tx, "")
	})
	tcheck(t, err, "deactivate")
	err = ts.acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		return store.SieveScriptDelete(tx, "broken")
	})
	tcheck(t, err, "delete broken script")

	// Redirect: queued with the account address as sender, original message unchanged.
	setScript(`redirect "bob@example.net";`)
	msg := makeMsg("DKIM-Signature: v=1; d=example.org; b=abc\n", "forward me")
	deliver(from, msg, nil)
	expect(counts{10, 2, 1, 1})
	ql := queued()
	qm := ql[0]
	if qm.Sender().String() != "mjl@mox.example" || qm.Recipient().String() != "bob@example.net" {
		t.Fatalf("redirect queued with sender %s and recipient %s", qm.Sender(), qm.Recipient())
	}
	if !strings.HasPrefix(string(qm.MsgPrefix), "Delivered-To: mjl@mox.example\r\nReceived: ") {
		t.Fatalf("unexpected redirect prefix %q", qm.MsgPrefix)
	}
	if qm.Size != int64(len(qm.MsgPrefix)+len(msg)) {
		t.Fatalf("redirect size %d, expected prefix and original message %d", qm.Size, len(qm.MsgPrefix)+len(msg))
	}

	// A redirect that loops is not sent, the message is kept.
	msg = makeMsg("Delivered-To: bob@example.net\n", "looping")
	deliver(from, msg, nil)
	expect(counts{12, 2, 1, 1}) // With notice.
	setScript(`redirect "bob@example.net";`)
	msg = makeMsg(strings.Repeat("Received: from x.example.org by y.example.org\n", sieveMaxHops), "many hops")
	deliver(from, msg, nil)
	expect(counts{14, 2, 1, 1})

	// Redirects count against the sending limit.
	err = ts.acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		for range 1000 {
			if err := tx.Insert(&store.Outgoing{Recipient: "x@example.net"}); err != nil {
				return err
			}
		}
		return nil
	})
	tcheck(t, err, "add outgoing")
	setScript(`redirect "bob@example.net";`)
	deliver(from, makeMsg("", "over limit"), nil)
	expect(counts{16, 2, 1, 1})
	_, err = bstore.QueryDB[store.Outgoing](ctxbg, ts.acc.DB).FilterNonzero(store.Outgoing{Recipient: "x@example.net"}).Delete()
	tcheck(t, err, "remove outgoing")

	// Vacation: one reply per sender per period, with the skips.
	setScript(`require "vacation"; vacation :days 2 :subject "Away" :from "mjl@mox.example" "I'm away.";`)
	deliver(from, makeMsg("", "hello 1"), nil)
	expect(counts{17, 2, 1, 2})
	ql = queued()
	for _, x := range ql {
		if x.Sender().IsZero() {
			qm = x
		}
	}
	if !qm.Sender().IsZero() || qm.Recipient().String() != "alice@example.org" {
		t.Fatalf("vacation queued with sender %s and recipient %s", qm.Sender(), qm.Recipient())
	}
	mr, err := queue.OpenMessage(ctxbg, qm.ID)
	tcheck(t, err, "open queued message")
	buf := make([]byte, qm.Size)
	_, err = mr.ReadAt(buf, 0)
	tcheck(t, err, "read queued message")
	mr.Close()
	for _, s := range []string{"Subject: Away\r\n", "Auto-Submitted: auto-replied\r\n", "In-Reply-To: <hello-1@example.org>\r\n", "To: <alice@example.org>\r\n", "\r\n\r\nI'm away.\r\n"} {
		if !strings.Contains(string(buf), s) {
			t.Fatalf("vacation reply does not contain %q:\n%s", s, buf)
		}
	}

	// Same sender again: no reply.
	deliver(from, makeMsg("", "hello 2"), nil)
	expect(counts{18, 2, 1, 2})
	// Other sender gets a reply.
	deliver("bob@example.org", strings.ReplaceAll(makeMsg("", "hello 3"), "alice@", "bob@"), nil)
	expect(counts{19, 2, 1, 3})

	// No replies to automatic mail, lists, null senders, or when not addressed to us.
	deliver("carol@example.org", makeMsg("Auto-Submitted: auto-generated\n", "auto"), nil)
	deliver("carol@example.org", makeMsg("List-Id: <list.example.org>\n", "list"), nil)
	deliver("carol@example.org", makeMsg("Precedence: bulk\n", "bulk"), nil)
	deliver("", makeMsg("", "null sender"), nil)
	deliver("mailer-daemon@example.org", makeMsg("", "daemon"), nil)
	deliver("carol@example.org", strings.ReplaceAll(makeMsg("", "bcc"), "To: <mjl@mox.example>", "To: <list@example.org>"), nil)
	expect(counts{25, 2, 1, 3})
	deliver("carol@example.org", makeMsg("", "carol"), nil)
	expect(counts{26, 2, 1, 4})
}
