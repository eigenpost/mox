package sieve

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// testMsg is a message with headers and a plain text body.
type testMsg struct {
	header [][2]string
	body   string
}

func (m testMsg) Header(name string) []string {
	var l []string
	for _, h := range m.header {
		if strings.EqualFold(h[0], name) {
			l = append(l, h[1])
		}
	}
	return l
}

func (m testMsg) Size() int64 {
	return int64(len(m.body)) + 500
}

func (m testMsg) Body(transform string, types []string) ([]string, error) {
	if transform == "content" && len(types) > 0 && !strings.HasPrefix(types[0], "text") && types[0] != "" {
		return nil, nil
	}
	return []string{m.body}, nil
}

var msg = testMsg{
	header: [][2]string{
		{"From", `"Alice" <alice@example.org>`},
		{"To", "bob@example.com, Other <other+tag@example.net>"},
		{"Subject", "=?utf-8?q?Caf=C3=A9_order?= [shop] 42"},
		{"Date", "Mon, 30 Nov 2026 22:30:00 +0000"},
		{"List-Id", "Shop news <news.shop.example.org>"},
		{"X-Count", "10"},
	},
	body: "Hello Bob,\r\nYour order has shipped.\r\n",
}

func run(t *testing.T, script string) Result {
	t.Helper()
	s, err := Parse(script)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r, err := s.Run(Input{
		Message:      msg,
		EnvelopeFrom: "bounce@example.org",
		EnvelopeTo:   "bob@example.com",
		Now:          time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC),
		MailboxExists: func(name string) bool {
			return name == "Shopping" || name == "INBOX"
		},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return r
}

func keep(flags ...string) FileInto {
	return FileInto{Keep: true, Flags: flags}
}

func into(mailbox string, flags ...string) FileInto {
	return FileInto{Mailbox: mailbox, Flags: flags}
}

func tcheck(t *testing.T, script string, exp Result) {
	t.Helper()
	r := run(t, script)
	for i := range r.FileInto {
		if len(r.FileInto[i].Flags) == 0 {
			r.FileInto[i].Flags = nil
		}
	}
	if !reflect.DeepEqual(r, exp) {
		t.Fatalf("script:\n%s\ngot  %#v\nwant %#v", script, r, exp)
	}
}

func TestActions(t *testing.T) {
	tcheck(t, ``, Result{FileInto: []FileInto{keep()}})
	tcheck(t, `keep;`, Result{FileInto: []FileInto{keep()}})
	tcheck(t, `discard;`, Result{Discard: true})
	tcheck(t, `stop; discard;`, Result{FileInto: []FileInto{keep()}})
	tcheck(t, `require "fileinto"; fileinto "Shopping";`, Result{FileInto: []FileInto{into("Shopping")}})
	tcheck(t, `require "fileinto"; fileinto "A"; fileinto "A"; keep;`, Result{FileInto: []FileInto{into("A"), keep()}})
	tcheck(t, `require ["fileinto", "copy"]; fileinto :copy "A";`, Result{FileInto: []FileInto{into("A"), keep()}})
	tcheck(t, `require ["fileinto", "mailbox"]; fileinto :create "New";`, Result{FileInto: []FileInto{{Mailbox: "New", Create: true}}})
	tcheck(t, `redirect "carol@example.net";`, Result{Redirects: []string{"carol@example.net"}})
	tcheck(t, `require "copy"; redirect :copy "carol@example.net"; redirect :copy "carol@example.net";`, Result{Redirects: []string{"carol@example.net"}, FileInto: []FileInto{keep()}})
	tcheck(t, `require "reject"; reject "go away";`, Result{Reject: true, RejectReason: "go away"})
	tcheck(t, `if true { discard; } else { keep; }`, Result{Discard: true})
	tcheck(t, `if false { discard; } elsif false { discard; } else { keep; }`, Result{FileInto: []FileInto{keep()}})
}

func TestTests(t *testing.T) {
	yes := Result{Discard: true}
	no := Result{FileInto: []FileInto{keep()}}
	check := func(script string, ok bool) {
		t.Helper()
		exp := no
		if ok {
			exp = yes
		}
		tcheck(t, script, exp)
	}
	ifs := func(require, test string, ok bool) {
		t.Helper()
		check(require+" if "+test+" { discard; }", ok)
	}

	ifs("", `address :is "from" "alice@example.org"`, true)
	ifs("", `address :is "from" "ALICE@example.org"`, true)
	ifs("", `address :comparator "i;octet" :is "from" "ALICE@example.org"`, false)
	ifs("", `address :domain :is "to" "example.net"`, true)
	ifs("", `address :localpart :is "to" "other+tag"`, true)
	ifs("", `address :all :contains ["to", "cc"] "bob@"`, true)
	ifs("", `header :contains "subject" "café"`, true)
	ifs("", `header :contains "subject" "CAFÉ"`, false) // ascii-casemap doesn't fold é.
	ifs(`require "comparator-i;unicode-casemap";`, `header :comparator "i;unicode-casemap" :contains "subject" "CAFÉ"`, true)
	ifs("", `header :matches "subject" "*[shop]*"`, true)
	ifs("", `header :matches "subject" "Caf? order*"`, true)
	ifs("", `header :matches "subject" "\\*"`, false)
	ifs("", `header :is "list-id" "x"`, false)
	ifs("", `header :contains "list-id" "news.shop.example.org"`, true)
	ifs("", `exists ["from", "date"]`, true)
	ifs("", `exists ["from", "x-absent"]`, false)
	ifs("", `size :over 100`, true)
	ifs("", `size :under 1K`, true)
	ifs("", `size :over 1M`, false)
	ifs("", `not true`, false)
	ifs("", `allof (true, false)`, false)
	ifs("", `anyof (false, true)`, true)
	ifs(`require "envelope";`, `envelope :is "from" "bounce@example.org"`, true)
	ifs(`require "envelope";`, `envelope :domain :is "to" "example.com"`, true)
	ifs(`require "body";`, `body :contains "shipped"`, true)
	ifs(`require "body";`, `body :content "image" :contains "shipped"`, false)
	ifs(`require "body";`, `body :raw :contains "order"`, true)
	ifs(`require "relational";`, `header :value "gt" "x-count" "9"`, false) // Casemap compares as strings.
	ifs(`require ["relational", "comparator-i;ascii-numeric"];`, `header :value "gt" :comparator "i;ascii-numeric" "x-count" "9"`, true)
	ifs(`require ["relational", "comparator-i;ascii-numeric"];`, `address :count "eq" :comparator "i;ascii-numeric" "to" "2"`, true)
	ifs(`require ["relational", "comparator-i;ascii-numeric"];`, `header :count "ge" :comparator "i;ascii-numeric" ["to", "from"] "3"`, false)
	ifs(`require "mailbox";`, `mailboxexists "Shopping"`, true)
	ifs(`require "mailbox";`, `mailboxexists ["Shopping", "Absent"]`, false)

	// Date: the message date is 2026-11-30 22:30 UTC, the current time 2026-12-01 09:30 UTC.
	ifs(`require "date";`, `date :is "date" "date" "2026-11-30"`, true)
	ifs(`require "date";`, `date :zone "+0200" :is "date" "date" "2026-12-01"`, true)
	ifs(`require "date";`, `date :originalzone :is "date" "zone" "+0000"`, true)
	ifs(`require "date";`, `date :is "date" "weekday" "1"`, true)
	ifs(`require "date";`, `date :is "date" "julian" "61374"`, true)
	ifs(`require "date";`, `currentdate :is "time" "09:30:00"`, true)
	ifs(`require "date";`, `currentdate :zone "-1000" :is "date" "2026-11-30"`, true)
	ifs(`require "date";`, `currentdate :is "iso8601" "2026-12-01T09:30:00+00:00"`, true)
	ifs(`require ["date", "relational"];`, `allof (currentdate :value "ge" "date" "2026-11-01", currentdate :value "le" "date" "2026-12-31")`, true)
	ifs(`require ["date", "relational"];`, `currentdate :value "le" "date" "2026-11-30"`, false)
}

func TestVariables(t *testing.T) {
	tcheck(t, `require ["variables", "fileinto"];
set "box" "Lists";
if header :matches "list-id" "*<*.*>" { fileinto "${box}/${2}"; }`,
		Result{FileInto: []FileInto{into("Lists/news")}})

	tcheck(t, `require ["variables", "fileinto"];
set :upperfirst :lower "a" "HELLO";
set :length "n" "${a}";
fileinto "${a}-${n}-${unknown}-${1}-${bad name}";`,
		Result{FileInto: []FileInto{into("Hello-5---${bad name}")}})

	tcheck(t, `require ["variables", "fileinto"];
set :quotewildcard "q" "a*b";
if string :is "${q}" "a\\*b" { fileinto "quoted"; }`,
		Result{FileInto: []FileInto{into("quoted")}})
}

func TestFlags(t *testing.T) {
	tcheck(t, `require ["imap4flags", "fileinto"];
addflag "\\Seen";
addflag ["\\Flagged", "\\seen"];
fileinto "A";
removeflag "\\Flagged";
keep;`,
		Result{FileInto: []FileInto{into("A", `\Seen`, `\Flagged`), keep(`\Seen`)}})

	tcheck(t, `require ["imap4flags", "fileinto"];
setflag "$work";
fileinto :flags "\\Answered" "A";
if hasflag :is "$WORK" { keep; }`,
		Result{FileInto: []FileInto{into("A", `\Answered`), keep("$work")}})

	tcheck(t, `require ["imap4flags", "variables"];
setflag "myflags" "a b";
addflag "myflags" "c";
if hasflag "myflags" "c" { addflag "\\Seen"; }`,
		Result{FileInto: []FileInto{keep(`\Seen`)}})
}

func TestVacation(t *testing.T) {
	tcheck(t, `require "vacation";
vacation :days 3 :subject "Away" :from "bob@example.com" :addresses ["bob@example.net"] :handle "h" "I'm away.";`,
		Result{
			FileInto: []FileInto{keep()},
			Vacation: &Vacation{Days: 3, Subject: "Away", From: "bob@example.com", Addresses: []string{"bob@example.net"}, Handle: "h", Reason: "I'm away."},
		})

	tcheck(t, "require \"vacation\";\r\nvacation text:\r\nline 1\r\n..dot\r\n.\r\n;",
		Result{FileInto: []FileInto{keep()}, Vacation: &Vacation{Reason: "line 1\r\n.dot\r\n"}})
}

func TestParseErrors(t *testing.T) {
	bad := []string{
		`fileinto "A";`, // Not required.
		`require "fileinto"; keep; require "fileinto";`, // Require after command.
		`require "bogus";`,
		`keep`,
		`if true keep;`,
		`if true { keep; `,
		`elsif true { keep; }`,
		`unknown;`,
		`if bogus { keep; }`,
		`if header :is "a" { keep; }`,
		`if header :contains :is "a" "b" { keep; }`,
		`if header :comparator "i;bogus" "a" "b" { keep; }`,
		`if header :comparator "i;ascii-numeric" "a" "b" { keep; }`, // Not required.
		`if size 10 { keep; }`,
		`if size :over :under 10 { keep; }`,
		`require "relational"; if header :value "xx" "a" "b" { keep; }`,
		`require "date"; if date "date" "century" "1" { keep; }`,
		`require "date"; if currentdate :zone "CET" "date" "x" { keep; }`,
		`require "variables"; set "1bad" "x";`,
		`require "vacation"; vacation :days "x" "reason";`,
		`redirect "not an address";`,
		`"string";`,
		`keep; /* unterminated`,
		`require "fileinto"; fileinto ["a", "b"];`,
		`require ["comparator-i;ascii-numeric"]; if header :contains :comparator "i;ascii-numeric" "a" "1" { keep; }`,
	}
	for _, s := range bad {
		if _, err := Parse(s); err == nil {
			t.Errorf("expected error for %q", s)
		} else if _, ok := err.(Error); !ok {
			t.Errorf("error for %q is %T, expected Error", s, err)
		}
	}

	_, err := Parse("keep;\n\nbogus;")
	if err == nil || err.(Error).Line != 3 {
		t.Fatalf("expected error on line 3, got %v", err)
	}
}

func TestRuntimeErrors(t *testing.T) {
	bad := []string{
		`require "reject"; keep; reject "x";`,
		`require "reject"; reject "x"; keep;`,
		`require "vacation"; vacation "a"; vacation "b";`,
		`redirect "a@example.org"; redirect "b@example.org"; redirect "c@example.org"; redirect "d@example.org"; redirect "e@example.org"; redirect "f@example.org";`,
		`require "variables"; set "a" "x"; redirect "${a}";`,
	}
	for _, s := range bad {
		sc, err := Parse(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if _, err := sc.Run(Input{Message: msg}); err == nil {
			t.Errorf("expected runtime error for %q", s)
		}
	}
}

func TestMatches(t *testing.T) {
	cases := []struct {
		value, pattern string
		ok             bool
		captures       []string
	}{
		{"[acme-users] [fwd] version 1.0 is out", "[*] *", true, []string{"[acme-users] [fwd] version 1.0 is out", "acme-users", "[fwd] version 1.0 is out"}},
		{"abc", "a?c", true, []string{"abc", "b"}},
		{"abc", "a*", true, []string{"abc", "bc"}},
		{"abc", "*c*", true, []string{"abc", "ab", ""}},
		{"abc", "abd", false, nil},
		{"a*c", `a\*c`, true, []string{"a*c"}},
		{"ABC", "a*", true, []string{"ABC", "BC"}},
		{strings.Repeat("a", 200), strings.Repeat("*a", 50) + "b", false, nil},
	}
	for _, c := range cases {
		ok, captures := matches("i;ascii-casemap", c.value, c.pattern)
		if ok != c.ok || !reflect.DeepEqual(captures, c.captures) {
			t.Errorf("matches %q %q: got %v %q, want %v %q", c.value, c.pattern, ok, captures, c.ok, c.captures)
		}
	}
}

func TestCompareNumeric(t *testing.T) {
	cases := []struct {
		a, b string
		exp  int
	}{
		{"10", "9", 1},
		{"009", "9", 0},
		{"x", "9", 1},
		{"x", "y", 0},
		{"123456789012345678901234567890", "2", 1},
	}
	for _, c := range cases {
		if r := compareNumeric(c.a, c.b); r != c.exp {
			t.Errorf("compareNumeric %q %q: got %d, want %d", c.a, c.b, r, c.exp)
		}
	}
}

// TestWebmailScript checks a script as generated by a webmail client with
// filters and an automatic reply, with two require lines and both blocks.
func TestWebmailScript(t *testing.T) {
	script := strings.ReplaceAll(`require ["fileinto", "mailbox", "imap4flags", "copy", "comparator-i;unicode-casemap"]; # client:require
# client:auto-reply {"on":true,"subject":"Away","body":"Back soon.","start":"2026-11-01","end":"2026-12-31","days":7}
require ["vacation", "date", "relational"];
if allof (currentdate :value "ge" "date" "2026-11-01",
          currentdate :value "le" "date" "2026-12-31",
          not exists "list-id",
          not header :contains "precedence" ["bulk", "list", "junk"],
          not header :matches "auto-submitted" "auto-*") {
  vacation :days 7 :subject "Away" :from "bob@example.com" :addresses ["bob@example.com"] "Back soon.";
}
# client:auto-reply end
# client:rules {"v":1,"rules":[]}
if header :comparator "i;unicode-casemap" :contains "subject" "CAFÉ" {
  addflag "\\Flagged";
  fileinto :create "Food";
}
if false {
  if anyof (address :all :comparator "i;unicode-casemap" :is "from" "a@example.org", address :all :comparator "i;unicode-casemap" :is "from" "b@example.org") {
    fileinto "Trash";
  }
}
if address :all :comparator "i;unicode-casemap" :contains ["to", "cc"] "bob@" {
  redirect :copy "carol@example.org";
}
if not address :all :comparator "i;unicode-casemap" :contains ["to", "cc"] "x" {
  stop;
}
# client:rules end
`, "\n", "\r\n")
	tcheck(t, script, Result{
		FileInto:  []FileInto{{Mailbox: "Food", Flags: []string{`\Flagged`}, Create: true}},
		Redirects: []string{"carol@example.org"},
	})

	// The test message has a List-Id, without it the reply is made.
	tcheck(t, strings.Replace(script, `not exists "list-id"`, `not exists "x-absent"`, 1), Result{
		FileInto:  []FileInto{{Mailbox: "Food", Flags: []string{`\Flagged`}, Create: true}},
		Redirects: []string{"carol@example.org"},
		Vacation:  &Vacation{Days: 7, Subject: "Away", From: "bob@example.com", Addresses: []string{"bob@example.com"}, Reason: "Back soon."},
	})
}
