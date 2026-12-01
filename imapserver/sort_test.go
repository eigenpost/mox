package imapserver

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/imapclient"
)

func (tc *testconn) xsort(nums ...uint32) {
	tc.t.Helper()

	tc.xuntagged(imapclient.UntaggedSort(nums))
}

// sortTestMsg returns a plain text message with the given headers. Empty values
// leave the header out.
func sortTestMsg(date, from, to, cc, subject, body string) string {
	var b strings.Builder
	add := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	add("Date", date)
	add("From", from)
	add("To", to)
	add("Cc", cc)
	add("Subject", subject)
	add("Content-Type", "text/plain; charset=utf-8")
	b.WriteString("\r\n")
	b.WriteString(body)
	b.WriteString("\r\n")
	return b.String()
}

func TestSort(t *testing.T) {
	testSort(t, false)
}

func TestSortUIDOnly(t *testing.T) {
	testSort(t, true)
}

func testSort(t *testing.T, uidonly bool) {
	tc := start(t, uidonly)
	defer tc.close()
	tc.login("mjl@mox.example", password0)

	tc.transactf("ok", "capability")
	var caps imapclient.UntaggedCapability
	tuntagged(t, tc.lastResponse.Untagged[0], &caps)
	if !slices.Contains(caps, imapclient.CapSort) {
		t.Fatalf("capabilities %v without SORT", caps)
	}
	// We don't implement ESORT and CONTEXT=SEARCH/SORT, or THREAD.
	for _, c := range caps {
		if c == "ESORT" || strings.HasPrefix(string(c), "CONTEXT=") || strings.HasPrefix(string(c), "THREAD=") {
			t.Fatalf("capabilities %v with unimplemented %s", caps, c)
		}
	}

	// Not selected.
	tc.transactf("no", "uid sort (arrival) utf-8 all")

	tc.client.Select("inbox")

	// Add and remove a message, so UIDs and sequence numbers differ by one.
	tc.client.Append("inbox", makeAppend(exampleMsg))
	tc.client.UIDStoreFlagsSet("1", true, `\Deleted`)
	tc.client.Expunge()

	day := func(d int) *time.Time {
		tm := time.Date(2022, time.January, d, 12, 0, 0, 0, time.UTC)
		return &tm
	}
	msgs := []struct {
		msg      string
		received *time.Time
	}{
		// Seq 1, UID 2.
		{sortTestMsg("Wed, 5 Jan 2022 10:00:00 +0000", "Bob <bob@example.com>", "carol@example.com", "", "Re: c", "first"), day(3)},
		// Seq 2, UID 3. Date in the evening of 1 Jan in -0800 is 2 Jan in UTC.
		{sortTestMsg("Sat, 1 Jan 2022 20:00:00 -0800", "alice@example.com", "Bob <BOB@example.com>", "dave@example.com", "[list] c", "second, longer body"), day(1)},
		// Seq 3, UID 4.
		{sortTestMsg("Tue, 4 Jan 2022 10:00:00 +0000", "Carol <carol@example.org>", "", "Alice <alice@example.org>", "Fwd: B", "third"), day(5)},
		// Seq 4, UID 5. No Date header, the internal date (3 Jan, 12:00) is used.
		{sortTestMsg("", "", "alice@example.net", "bob@example.net", "b (fwd)", "fourth, with a body that is longest"), day(3)},
		// Seq 5, UID 6.
		{sortTestMsg("Sat, 1 Jan 2022 10:00:00 +0000", "dave@example.com", "bob@example.org", "", "A", "5"), day(2)},
	}
	for _, m := range msgs {
		tc.client.Append("inbox", imapclient.Append{Received: m.received, Size: int64(len(m.msg)), Data: strings.NewReader(m.msg)})
	}

	// For both the sequence number and UID variants. UIDs are one higher.
	check := func(criteria string, exp ...uint32) {
		t.Helper()
		if !uidonly {
			tc.transactf("ok", "sort %s", criteria)
			tc.xsort(exp...)
		}
		var uids []uint32
		for _, v := range exp {
			uids = append(uids, v+1)
		}
		tc.transactf("ok", "uid sort %s", criteria)
		tc.xsort(uids...)
	}

	// Like the examples in ../rfc/5256:296, on our messages.
	check("(SUBJECT REVERSE DATE) UTF-8 ALL", 5, 3, 4, 1, 2)
	check("(SUBJECT) UTF-8 SINCE 3-Jan-2022", 3, 4, 1)
	check(`(SUBJECT) US-ASCII TEXT "not in mailbox"`)

	check("(ARRIVAL) UTF-8 ALL", 2, 5, 1, 4, 3)
	check("(REVERSE ARRIVAL) UTF-8 ALL", 3, 1, 4, 5, 2)
	check("(DATE) UTF-8 ALL", 5, 2, 4, 3, 1)
	check("(REVERSE DATE) UTF-8 ALL", 1, 3, 4, 2, 5)
	check("(SIZE) UTF-8 ALL", 5, 4, 1, 3, 2)
	check("(REVERSE SIZE) UTF-8 ALL", 2, 3, 1, 4, 5)

	// Localparts of the first address, case-insensitive. Missing headers sort first,
	// ties in sequence order.
	check("(FROM) UTF-8 ALL", 4, 2, 1, 3, 5)
	check("(TO) UTF-8 ALL", 3, 4, 2, 5, 1)
	check("(CC) UTF-8 ALL", 1, 5, 3, 4, 2)
	check("(REVERSE CC) UTF-8 ALL", 2, 4, 3, 1, 5)
	check("(CC SUBJECT) UTF-8 ALL", 5, 1, 3, 4, 2)

	// REVERSE does not reverse the implicit sequence number order.
	check("(SUBJECT) UTF-8 ALL", 5, 3, 4, 1, 2)
	check("(REVERSE SUBJECT) UTF-8 ALL", 1, 2, 3, 4, 5)
	check("(REVERSE SUBJECT REVERSE DATE) UTF-8 ALL", 1, 2, 3, 4, 5)

	// Search criteria as with SEARCH, including word searches.
	check("(DATE) UTF-8 FROM alice", 2)
	check("(DATE) UTF-8 OR SUBJECT b SUBJECT c", 2, 4, 3, 1)
	check("(DATE) UTF-8 BODY body", 2, 4)
	check("(DATE) UTF-8 NOT BODY body", 5, 3, 1)
	check("(SIZE) UTF-8 UID 3:5", 4, 3, 2)
	check("(SIZE) UTF-8 UID 5:*", 5, 4)
	if !uidonly {
		check("(REVERSE SIZE) UTF-8 2:3", 2, 3)
	}

	// Case-insensitive command and criteria.
	if !uidonly {
		tc.transactf("ok", "Sort (Reverse Arrival) utf-8 All")
		tc.xsort(3, 1, 4, 5, 2)
	}

	// With MODSEQ in the search program, the highest modseq is returned too.
	tc.transactf("ok", "uid sort (arrival) utf-8 modseq 0")
	var sortModSeq imapclient.UntaggedSortModSeq
	tuntagged(t, tc.lastResponse.Untagged[0], &sortModSeq)
	if !slices.Equal(sortModSeq.Nums, []uint32{3, 6, 2, 5, 4}) || sortModSeq.ModSeq == 0 {
		t.Fatalf("got %#v, expected UIDs 3 6 2 5 4 and a modseq", sortModSeq)
	}
	// But not when nothing matches.
	tc.transactf("ok", "uid sort (arrival) utf-8 modseq 0 subject absent")
	tc.xsort()

	// Errors.
	tc.transactf("no", "uid sort (arrival) iso-8859-1 all")
	tc.xcode(imapclient.CodeBadCharset(nil))
	tc.transactf("bad", "uid sort (arrival) all")       // Missing charset.
	tc.transactf("bad", "uid sort () utf-8 all")        // Empty criteria.
	tc.transactf("bad", "uid sort (reverse) utf-8 all") // REVERSE without key.
	tc.transactf("bad", "uid sort (bogus) utf-8 all")
	tc.transactf("bad", "uid sort (arrival) utf-8")                          // Missing search key.
	tc.transactf("bad", "uid sort return (all) (arrival) utf-8 all")         // ESORT not implemented.
	tc.transactf("bad", "uid sort (displayfrom) utf-8 all")                  // RFC 5957 not implemented.
	tc.transactf("bad", "uid sort (arrival)  utf-8 all")                     // Double space.
	tc.transactf("bad", "uid sort (arrival reverse) utf-8 all")              // Trailing REVERSE.
	tc.transactf("bad", "uid sort arrival utf-8 all")                        // Without parentheses.
	tc.transactf("bad", "uid sort (arrival) utf-8 all extra-garbage-search") // Unknown search key.

	if uidonly {
		tc.transactf("bad", "sort (arrival) utf-8 all")
		tc.xcodeWord("UIDREQUIRED")
		tc.transactf("bad", "uid sort (arrival) utf-8 1:2")
		tc.xcodeWord("UIDREQUIRED")
	}

	// After enabling IMAP4rev2, SORT still returns SORT responses, ESEARCH responses
	// are only for SEARCH and ESORT.
	tc.client.Enable(imapclient.CapIMAP4rev2)
	tc.transactf("ok", "uid sort (subject reverse date) utf-8 all")
	tc.xsort(6, 4, 5, 2, 3)
}

// Strings are compared with unicode-casemap, and messages with non-ASCII headers
// are sorted after enabling UTF8=ACCEPT.
func TestSortUTF8(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Enable(imapclient.CapUTF8Accept)
	tc.client.Select("inbox")

	subjects := []string{
		"zebra",
		"=?utf-8?q?=C3=89clair?=", // Éclair, decomposed to E and a combining accent.
		"été",                     // Lower case, in UTF-8.
		"Eagle",
		"fish",
		"Fig",
	}
	for _, s := range subjects {
		msg := sortTestMsg("", "", "", "", s, "x")
		tc.transactf("ok", "append inbox UTF8 (~{%d+}\r\n%s)", len(msg), msg)
	}

	tc.transactf("ok", "sort (subject) utf-8 all")
	tc.xsort(4, 2, 3, 6, 5, 1)

	tc.transactf("ok", `sort (subject) utf-8 subject "été"`)
	tc.xsort(3)

	// Charset US-ASCII is still accepted with UTF8=ACCEPT, SORT requires a charset.
	tc.transactf("ok", "sort (reverse subject) us-ascii all")
	tc.xsort(1, 5, 6, 3, 2, 4)
}

// Sorting a mailbox with many messages.
func TestSortLarge(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Select("inbox")

	const n = 1000
	r := rand.New(rand.NewSource(1))
	base := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	type testMsg struct {
		seq      uint32
		size     int
		date     time.Time
		received time.Time
		subject  string
	}
	var all []testMsg
	var appends []imapclient.Append
	for i := range n {
		date := base.Add(time.Duration(r.Intn(1000*24)) * time.Hour)
		received := base.Add(time.Duration(r.Intn(1000*24)) * time.Hour)
		subject := fmt.Sprintf("subject %03d", r.Intn(100))
		msg := sortTestMsg(date.Format(message822Date), "alice@example.com", "bob@example.com", "", subject, strings.Repeat("x", r.Intn(2000)))
		all = append(all, testMsg{uint32(i + 1), len(msg), date, received, subject})
		appends = append(appends, imapclient.Append{Received: &received, Size: int64(len(msg)), Data: strings.NewReader(msg)})
	}
	tc.client.MultiAppend("inbox", appends[0], appends[1:]...)

	seqs := func(l []testMsg) []uint32 {
		var r []uint32
		for _, m := range l {
			r = append(r, m.seq)
		}
		return r
	}
	sorted := func(cmp func(a, b testMsg) int) []uint32 {
		l := slices.Clone(all)
		slices.SortStableFunc(l, cmp)
		return seqs(l)
	}

	tc.transactf("ok", "sort (date) utf-8 all")
	tc.xsort(sorted(func(a, b testMsg) int { return a.date.Compare(b.date) })...)

	tc.transactf("ok", "sort (reverse arrival) utf-8 all")
	tc.xsort(sorted(func(a, b testMsg) int { return b.received.Compare(a.received) })...)

	tc.transactf("ok", "sort (subject reverse size) utf-8 all")
	tc.xsort(sorted(func(a, b testMsg) int {
		if r := strings.Compare(a.subject, b.subject); r != 0 {
			return r
		}
		return b.size - a.size
	})...)

	tc.transactf("ok", "sort (size) utf-8 larger 1000")
	var large []testMsg
	for _, m := range all {
		if m.size > 1000 {
			large = append(large, m)
		}
	}
	slices.SortStableFunc(large, func(a, b testMsg) int { return a.size - b.size })
	tc.xsort(seqs(large)...)
}

// Date format for message headers, without the optional day of week.
const message822Date = "2 Jan 2006 15:04:05 -0700"
