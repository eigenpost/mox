package imapserver

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/store"
)

// Sort keys, in the order of the ABNF. ../rfc/5256:764
var sortKeyWords = []string{"ARRIVAL", "CC", "DATE", "FROM", "SIZE", "SUBJECT", "TO"}

type sortCriterion struct {
	key     string // One of sortKeyWords.
	reverse bool
}

// sortMsg holds the values of a matching message needed for comparing it with
// other messages. Strings are already in the form used for comparing.
type sortMsg struct {
	uid      store.UID
	received time.Time
	size     int64
	date     time.Time
	subject  string
	from     string
	to       string
	cc       string
}

// State: Selected
func (c *conn) cmdSort(tag, cmd string, p *parser) {
	c.cmdxSort(false, tag, cmd, p)
}

// State: Selected
func (c *conn) cmdUIDSort(tag, cmd string, p *parser) {
	c.cmdxSort(true, tag, cmd, p)
}

// Sort returns the messages matching search criteria, ordered by sort criteria.
// All values used for sorting come from the message index, the message files are
// not read for sorting. Searching may still need them, e.g. for BODY.
//
// State: Selected
func (c *conn) cmdxSort(isUID bool, tag, cmd string, p *parser) {
	// Command: ../rfc/5256:183
	// Examples: ../rfc/5256:296
	// Syntax: ../rfc/5256:758

	p.xspace()
	p.xtake("(")
	var criteria []sortCriterion
	for {
		var sc sortCriterion
		if p.take("REVERSE ") {
			sc.reverse = true
		}
		sc.key = p.xtakelist(sortKeyWords...)
		criteria = append(criteria, sc)
		if !p.take(" ") {
			break
		}
	}
	p.xtake(")")

	// The charset is required for SORT, unlike for SEARCH. Clients that enabled
	// UTF8=ACCEPT still have to send one, we accept US-ASCII and UTF-8 in all cases.
	// ../rfc/5256:201 ../rfc/6855:198
	p.xspace()
	charset := p.xastring()

	p.xspace()
	sk := p.xsearchProgram()

	xcheckSearchCharset(charset)

	// Sequence set search program must be rejected with UIDONLY enabled. ../rfc/9586:220
	if c.uidonly && sk.hasSequenceNumbers() {
		xsyntaxCodeErrorf("UIDREQUIRED", "cannot search message sequence numbers in search program with uidonly enabled")
	}

	bodySearch, textSearch := prepareWordSearches(sk)

	var needEnvelope bool
	for _, sc := range criteria {
		switch sc.key {
		case "CC", "DATE", "FROM", "TO":
			needEnvelope = true
		}
	}

	// Note: we only hold the account rlock for verifying the mailbox at the start.
	c.account.RLock()
	runlock := c.account.RUnlock
	// Note: in a defer because we replace it below.
	defer func() {
		runlock()
	}()

	var msgs []sortMsg
	var maxModSeq store.ModSeq

	// Like SEARCH, we let clients know we are still working on slow requests.
	// ../rfc/9585:109
	inProgressLast := time.Now()
	inProgressTag := "nil"
	if !strings.Contains(tag, "]") {
		inProgressTag = dquote(tag).pack(c)
	}

	c.xdbread(func(tx *bstore.Tx) {
		mb := c.xmailboxID(tx, c.mailboxID) // Validate.

		runlock()
		runlock = func() {}

		msgCount := uint32(mb.MailboxCounts.Total + mb.MailboxCounts.Deleted)
		if !c.uidonly {
			msgCount = c.exists
		}
		goal := "nil"
		if msgCount > 0 {
			goal = fmt.Sprintf("%d", msgCount)
		}

		// For UID sets with a star, see cmdxSearch.
		var cachedHighestUID store.UID
		xhighestUID := func() store.UID {
			if cachedHighestUID > 0 {
				return cachedHighestUID
			}

			q := bstore.QueryTx[store.Message](tx)
			q.FilterNonzero(store.Message{MailboxID: mb.ID})
			q.FilterEqual("Expunged", false)
			q.FilterLess("UID", c.uidnext)
			q.SortDesc("UID")
			q.Limit(1)
			m, err := q.Get()
			if err == bstore.ErrAbsent {
				xuserErrorf("cannot use * on empty mailbox")
			}
			xcheckf(err, "get last uid")
			cachedHighestUID = m.UID
			return cachedHighestUID
		}

		var progress uint32
		q := bstore.QueryTx[store.Message](tx)
		q.FilterNonzero(store.Message{MailboxID: mb.ID})
		q.FilterEqual("Expunged", false)
		q.FilterLess("UID", c.uidnext)
		q.SortAsc("UID")
		for m, err := range q.All() {
			xcheckf(err, "list messages in mailbox")

			if time.Since(inProgressLast) > inProgressPeriod {
				c.xwritelinef("* OK [INPROGRESS (%s %d %s)] still sorting", inProgressTag, progress, goal)
				inProgressLast = time.Now()
			}
			progress++

			// The sequence number is set by searchMatch for the selected mailbox.
			if !c.searchMatch(tx, msgCount, 0, m, *sk, bodySearch, textSearch, xhighestUID) {
				continue
			}
			maxModSeq = max(maxModSeq, m.ModSeq)
			msgs = append(msgs, c.sortMessage(m, needEnvelope))
		}
	})

	// Messages are in UID order, which is also the order of sequence numbers. A stable
	// sort keeps that order for messages with equal sort values, the implicit last
	// criterion. REVERSE does not apply to it. ../rfc/5256:231 ../rfc/5256:268
	slices.SortStableFunc(msgs, func(a, b sortMsg) int {
		for _, sc := range criteria {
			r := compareSortMsg(sc.key, a, b)
			if sc.reverse {
				r = -r
			}
			if r != 0 {
				return r
			}
		}
		return 0
	})

	// Response syntax: ../rfc/5256:779 ../rfc/7162:2568
	var b strings.Builder
	b.WriteString("* SORT")
	for _, sm := range msgs {
		v := uint32(sm.uid)
		if !isUID {
			v = uint32(c.xsequence(sm.uid))
		}
		fmt.Fprintf(&b, " %d", v)
	}
	// With CONDSTORE, a MODSEQ criterion causes the highest modseq of the returned
	// messages to be added to a non-empty response. ../rfc/7162:1195
	if sk.hasModseq() && len(msgs) > 0 {
		fmt.Fprintf(&b, " (MODSEQ %d)", maxModSeq.Client())
	}
	c.xbwritelinef("%s", b.String())

	c.ok(tag, cmd)
}

// sortMessage gathers the values for sorting from the message index. The
// envelope is only decoded when a sort criterion needs it.
func (c *conn) sortMessage(m store.Message, needEnvelope bool) sortMsg {
	sm := sortMsg{
		uid:      m.UID,
		received: m.Received,
		size:     m.Size,
		// The base subject is kept with the message, for threading, in lower case. We
		// compare case-insensitively, so lower case is fine. ../rfc/5256:90
		subject: sortCollate(m.SubjectBase),
	}
	if !needEnvelope {
		return sm
	}

	var env *message.Envelope
	if m.ParsedBuf != nil {
		// Only the envelope is decoded, the other fields of the parsed message are skipped.
		var part struct {
			Envelope *message.Envelope
		}
		if err := json.Unmarshal(m.ParsedBuf, &part); err != nil {
			c.log.Debugx("decoding envelope for sort", err, slog.Any("uid", m.UID), slog.Int64("msgid", m.ID))
		} else {
			env = part.Envelope
		}
	}

	// Without a usable sent date, the internal date is used. ../rfc/5256:155
	sm.date = m.Received
	if env == nil {
		return sm
	}
	if !env.Date.IsZero() {
		sm.date = env.Date
	}
	sm.from = sortAddressMailbox(env.From)
	sm.to = sortAddressMailbox(env.To)
	sm.cc = sortAddressMailbox(env.CC)
	return sm
}

// sortAddressMailbox returns the addr-mailbox (localpart) of the first address,
// or the empty string. ../rfc/5256:257
func sortAddressMailbox(l []message.Address) string {
	if len(l) == 0 {
		return ""
	}
	return sortCollate(l[0].User)
}

// sortCollate returns s in a form that can be compared byte by byte to sort
// according to the i;unicode-casemap collation: each character titlecased and
// then decomposed. ../rfc/5256:860 ../rfc/5051:69
func sortCollate(s string) string {
	// Invalid UTF-8 is compared as is. ../rfc/5051:84
	if !utf8.ValidString(s) {
		return s
	}
	return norm.NFKD.String(strings.Map(unicode.ToTitle, s))
}

func compareSortMsg(key string, a, b sortMsg) int {
	switch key {
	case "ARRIVAL":
		return a.received.Compare(b.received)
	case "CC":
		return strings.Compare(a.cc, b.cc)
	case "DATE":
		return a.date.Compare(b.date)
	case "FROM":
		return strings.Compare(a.from, b.from)
	case "SIZE":
		return cmp.Compare(a.size, b.size)
	case "SUBJECT":
		return strings.Compare(a.subject, b.subject)
	case "TO":
		return strings.Compare(a.to, b.to)
	}
	panic(serverError{fmt.Errorf("missing case for sort key %q", key)})
}
