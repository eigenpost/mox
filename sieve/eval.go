package sieve

import (
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

// Message gives the interpreter access to the message being delivered.
type Message interface {
	// Header returns the values of the header fields with the name (compared
	// case-insensitively), in message order, unfolded, without RFC 2047 decoding.
	Header(name string) []string

	// Size returns the size of the message in bytes.
	Size() int64

	// Body returns the body for the "body" test. Transform is "raw" for the
	// undecoded body after the header, "text" for the decoded text parts, or
	// "content" for decoded parts with a content type in contentTypes (a type like
	// "text" matches all its subtypes, "" matches all parts). Text is returned as
	// UTF-8.
	Body(transform string, contentTypes []string) ([]string, error)
}

// Input is a message and its delivery context to run a script on.
type Input struct {
	Message      Message
	EnvelopeFrom string // SMTP MAIL FROM address, empty for the null sender.
	EnvelopeTo   string // SMTP RCPT TO address.

	// Now is the current time for "currentdate", in the zone used for dates
	// without :zone or :originalzone.
	Now time.Time

	// MailboxExists returns whether a mailbox exists, for "mailboxexists". If nil,
	// mailboxes are considered absent.
	MailboxExists func(name string) bool

	// WordDecoder decodes RFC 2047 encoded-words in header values. If nil, a
	// decoder for UTF-8, US-ASCII and ISO-8859-1 is used.
	WordDecoder *mime.WordDecoder
}

// Result holds the actions taken by a script.
type Result struct {
	// FileInto lists where to store the message, in order, without duplicate
	// mailboxes. A keep (explicit or implicit) is an entry with Keep set and an empty
	// Mailbox, meaning the default mailbox.
	FileInto []FileInto

	// Redirects are addresses to send the message to.
	Redirects []string

	// Reject is set if the message is to be refused with RejectReason.
	Reject       bool
	RejectReason string

	// Discard is set if the script explicitly discarded the message and nothing else
	// stores it.
	Discard bool

	// Vacation is set if an automatic reply is to be considered. The caller decides
	// whether to actually reply, e.g. not to automated messages and not more than once
	// per period.
	Vacation *Vacation
}

// FileInto is a mailbox to store the message in.
type FileInto struct {
	Keep    bool     // Store in the default mailbox, Mailbox is empty.
	Mailbox string   // For fileinto.
	Flags   []string // IMAP flags and keywords to set, e.g. `\Seen`.
	Create  bool     // Create mailbox if it doesn't exist, from fileinto :create.
}

// Vacation holds the parameters of a vacation action, RFC 5230.
type Vacation struct {
	Days      int64 // Zero if not specified.
	Subject   string
	From      string
	Addresses []string
	Mime      bool // Reason is a MIME entity, including headers.
	Handle    string
	Reason    string
}

// Runtime limits.
const (
	maxRedirects       = 5
	maxFileInto        = 32
	maxVariables       = 128
	maxVariableNameLen = 32
	maxVariableLen     = 4000
)

// errStop is used to unwind on "stop".
var errStop = errors.New("stop")

type runtime struct {
	s         *Script
	in        Input
	vars      map[string]string // Lower-case names.
	matchVars []string
	flags     []string // Internal flags variable from imap4flags.

	implicitKeep bool
	result       Result
	dec          *mime.WordDecoder
}

var defaultWordDecoder = &mime.WordDecoder{}

// Run executes the script for the message. If an error is returned, the actions
// must not be taken, the message should be stored as if there were no script
// (implicit keep), RFC 5228 section 2.10.6.
func (s *Script) Run(in Input) (Result, error) {
	rt := &runtime{s: s, in: in, vars: map[string]string{}, implicitKeep: true, dec: in.WordDecoder}
	if rt.dec == nil {
		rt.dec = defaultWordDecoder
	}
	if rt.in.Now.IsZero() {
		rt.in.Now = time.Now()
	}
	err := rt.commands(s.cmds)
	if err != nil && err != errStop {
		return Result{}, err
	}
	r := rt.result
	if rt.implicitKeep {
		r.addFileInto(FileInto{Keep: true, Flags: rt.flags})
	}
	r.Discard = len(r.FileInto) == 0 && len(r.Redirects) == 0 && !r.Reject
	return r, nil
}

func (r *Result) addFileInto(f FileInto) {
	for _, x := range r.FileInto {
		if x.Keep == f.Keep && x.Mailbox == f.Mailbox {
			return
		}
	}
	f.Flags = append([]string(nil), f.Flags...)
	r.FileInto = append(r.FileInto, f)
}

func (rt *runtime) commands(l []*command) error {
	for _, c := range l {
		if err := rt.command(c); err != nil {
			return err
		}
	}
	return nil
}

// str returns string with variables expanded, if the script uses variables.
func (rt *runtime) str(s string) string {
	if !rt.s.require["variables"] || !strings.Contains(s, "${") {
		return s
	}
	return rt.expand(s)
}

func (rt *runtime) strs(l []string) []string {
	if !rt.s.require["variables"] {
		return l
	}
	r := make([]string, len(l))
	for i, s := range l {
		r[i] = rt.str(s)
	}
	return r
}

func (rt *runtime) command(c *command) error {
	a := c.args
	switch c.name {
	case "if":
		for i, t := range c.conds {
			ok := true
			if t != nil {
				var err error
				ok, err = rt.test(t)
				if err != nil {
					return err
				}
			}
			if ok {
				return rt.commands(c.blocks[i])
			}
		}
		return nil

	case "stop":
		return errStop

	case "keep":
		if err := rt.checkReject(c); err != nil {
			return err
		}
		rt.implicitKeep = false
		rt.result.addFileInto(FileInto{Keep: true, Flags: rt.actionFlags(a)})

	case "discard":
		rt.implicitKeep = false

	case "fileinto":
		if err := rt.checkReject(c); err != nil {
			return err
		}
		if len(rt.result.FileInto) >= maxFileInto {
			return errorf(c.line, "too many fileinto actions")
		}
		if !a.has("copy") {
			rt.implicitKeep = false
		}
		mailbox := rt.str(a.pos[0].strs[0])
		rt.result.addFileInto(FileInto{Mailbox: mailbox, Flags: rt.actionFlags(a), Create: a.has("create")})

	case "redirect":
		if err := rt.checkReject(c); err != nil {
			return err
		}
		addr := rt.str(a.pos[0].strs[0])
		pa, err := parseAddress(addr)
		if err != nil {
			return errorf(c.line, "bad redirect address %q", addr)
		}
		if len(rt.result.Redirects) >= maxRedirects {
			return errorf(c.line, "too many redirects")
		}
		if !a.has("copy") {
			rt.implicitKeep = false
		}
		for _, r := range rt.result.Redirects {
			if strings.EqualFold(r, pa) {
				return nil
			}
		}
		rt.result.Redirects = append(rt.result.Redirects, pa)

	case "reject":
		// Reject cannot be combined with actions that deliver or reply, RFC 5429 section 2.1.
		if len(rt.result.FileInto) > 0 || len(rt.result.Redirects) > 0 || rt.result.Vacation != nil {
			return errorf(c.line, "reject cannot be combined with keep, fileinto, redirect or vacation")
		}
		if rt.result.Reject {
			return errorf(c.line, "multiple reject actions")
		}
		rt.implicitKeep = false
		rt.result.Reject = true
		rt.result.RejectReason = rt.str(a.pos[0].strs[0])

	case "vacation":
		if err := rt.checkReject(c); err != nil {
			return err
		}
		if rt.result.Vacation != nil {
			return errorf(c.line, "multiple vacation actions")
		}
		v := &Vacation{Reason: rt.str(a.pos[0].strs[0]), Mime: a.has("mime")}
		if t, ok := a.tags["days"]; ok {
			v.Days = t.num
		}
		if t, ok := a.tags["subject"]; ok {
			v.Subject = rt.str(t.strs[0])
		}
		if t, ok := a.tags["from"]; ok {
			v.From = rt.str(t.strs[0])
			if _, err := parseAddress(v.From); err != nil {
				return errorf(c.line, "bad vacation :from address %q", v.From)
			}
		}
		if t, ok := a.tags["addresses"]; ok {
			v.Addresses = rt.strs(t.strs)
		}
		if t, ok := a.tags["handle"]; ok {
			v.Handle = rt.str(t.strs[0])
		}
		rt.result.Vacation = v

	case "set":
		return rt.set(c)

	case "setflag", "addflag", "removeflag":
		var cur []string
		var name string
		if len(a.pos) == 2 {
			name = strings.ToLower(rt.str(a.pos[0].strs[0]))
			cur = splitFlags(rt.vars[name])
		} else {
			cur = rt.flags
		}
		l := splitFlags(strings.Join(rt.strs(a.pos[len(a.pos)-1].strs), " "))
		switch c.name {
		case "setflag":
			cur = addFlags(nil, l)
		case "addflag":
			cur = addFlags(cur, l)
		case "removeflag":
			cur = removeFlags(cur, l)
		}
		if name != "" {
			return rt.setVar(c.line, name, strings.Join(cur, " "))
		}
		rt.flags = cur

	default:
		return errorf(c.line, "unknown command %q", c.name)
	}
	return nil
}

// checkReject returns an error if an earlier reject makes this action invalid.
func (rt *runtime) checkReject(c *command) error {
	if rt.result.Reject {
		return errorf(c.line, "%s cannot be combined with reject", c.name)
	}
	return nil
}

// actionFlags returns the flags for keep or fileinto, from :flags or the internal
// flags variable.
func (rt *runtime) actionFlags(a args) []string {
	if t, ok := a.tags["flags"]; ok {
		return addFlags(nil, splitFlags(strings.Join(rt.strs(t.strs), " ")))
	}
	return rt.flags
}

func splitFlags(s string) []string {
	return strings.Fields(s)
}

// addFlags adds flags not yet present, comparing case-insensitively, RFC 5232 section 3.
func addFlags(cur, add []string) []string {
	r := append([]string(nil), cur...)
next:
	for _, f := range add {
		for _, x := range r {
			if strings.EqualFold(x, f) {
				continue next
			}
		}
		r = append(r, f)
	}
	return r
}

func removeFlags(cur, remove []string) []string {
	var r []string
next:
	for _, f := range cur {
		for _, x := range remove {
			if strings.EqualFold(x, f) {
				continue next
			}
		}
		r = append(r, f)
	}
	return r
}

func (rt *runtime) setVar(line int, name, value string) error {
	if _, ok := rt.vars[name]; !ok && len(rt.vars) >= maxVariables {
		return errorf(line, "too many variables")
	}
	if len(value) > maxVariableLen {
		value = value[:maxVariableLen]
	}
	rt.vars[name] = value
	return nil
}

// set implements the "set" command with its modifiers, applied from highest to
// lowest precedence, RFC 5229 section 4.
func (rt *runtime) set(c *command) error {
	a := c.args
	name := strings.ToLower(a.pos[0].strs[0])
	v := rt.str(a.pos[1].strs[0])
	for _, m := range []string{"lower", "upper", "lowerfirst", "upperfirst", "quotewildcard", "length"} {
		if !a.has(m) {
			continue
		}
		switch m {
		case "lower":
			v = strings.ToLower(v)
		case "upper":
			v = strings.ToUpper(v)
		case "lowerfirst", "upperfirst":
			if v != "" {
				r := []rune(v)
				if m == "lowerfirst" {
					r[0] = []rune(strings.ToLower(string(r[0])))[0]
				} else {
					r[0] = []rune(strings.ToUpper(string(r[0])))[0]
				}
				v = string(r)
			}
		case "quotewildcard":
			v = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`).Replace(v)
		case "length":
			v = strconv.Itoa(len([]rune(v)))
		}
	}
	return rt.setVar(c.line, name, v)
}

// expand replaces ${name} and ${digit} references, RFC 5229 section 3. Unknown
// variables are empty. Text that isn't a valid reference is left as is.
func (rt *runtime) expand(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		s = s[i:]
		end := strings.IndexByte(s, '}')
		if end < 0 {
			b.WriteString(s)
			return b.String()
		}
		name := s[2:end]
		if n, err := strconv.Atoi(name); err == nil && name != "" && isDigit(name[0]) {
			if n < len(rt.matchVars) {
				b.WriteString(rt.matchVars[n])
			}
			s = s[end+1:]
		} else if validVariableName(name) {
			b.WriteString(rt.vars[strings.ToLower(name)])
			s = s[end+1:]
		} else {
			b.WriteString("${")
			s = s[2:]
		}
	}
}

func (rt *runtime) test(t *test) (bool, error) {
	a := t.args
	switch t.name {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "not":
		ok, err := rt.test(t.tests[0])
		return !ok, err
	case "allof":
		for _, st := range t.tests {
			if ok, err := rt.test(st); err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	case "anyof":
		for _, st := range t.tests {
			if ok, err := rt.test(st); err != nil || ok {
				return ok, err
			}
		}
		return false, nil

	case "exists":
		for _, h := range rt.strs(a.pos[0].strs) {
			if len(rt.in.Message.Header(h)) == 0 {
				return false, nil
			}
		}
		return true, nil

	case "size":
		size := rt.in.Message.Size()
		if a.has("over") {
			return size > a.pos[0].num, nil
		}
		return size < a.pos[0].num, nil

	case "header":
		var values []string
		for _, h := range rt.strs(a.pos[0].strs) {
			for _, v := range rt.in.Message.Header(h) {
				values = append(values, rt.decode(v))
			}
		}
		return rt.match(a, values, rt.strs(a.pos[1].strs))

	case "address":
		var values []string
		for _, h := range rt.strs(a.pos[0].strs) {
			for _, v := range rt.in.Message.Header(h) {
				for _, addr := range rt.addresses(v) {
					values = append(values, addressPart(addr, a.addrPart))
				}
			}
		}
		return rt.match(a, values, rt.strs(a.pos[1].strs))

	case "envelope":
		var values []string
		for _, part := range rt.strs(a.pos[0].strs) {
			var addr string
			switch strings.ToLower(part) {
			case "from":
				addr = rt.in.EnvelopeFrom
			case "to":
				addr = rt.in.EnvelopeTo
			default:
				return false, errorf(t.line, "unsupported envelope part %q", part)
			}
			// The null sender only matches the empty string, and only with :all,
			// RFC 5228 section 5.4.
			if addr == "" && a.addrPart != "all" {
				continue
			}
			values = append(values, addressPart(addr, a.addrPart))
		}
		return rt.match(a, values, rt.strs(a.pos[1].strs))

	case "body":
		transform := "text"
		var types []string
		if a.has("raw") {
			transform = "raw"
		} else if ct, ok := a.tags["content"]; ok {
			transform = "content"
			types = rt.strs(ct.strs)
		}
		values, err := rt.in.Message.Body(transform, types)
		if err != nil {
			return false, fmt.Errorf("reading body: %w", err)
		}
		return rt.match(a, values, rt.strs(a.pos[0].strs))

	case "date":
		header := rt.str(a.pos[0].strs[0])
		part := strings.ToLower(rt.str(a.pos[1].strs[0]))
		var values []string
		for _, v := range rt.in.Message.Header(header) {
			tm, err := mail.ParseDate(strings.TrimSpace(v))
			if err != nil {
				// Unparsable dates don't match, RFC 5260 section 4.
				continue
			}
			if z, ok := a.tags["zone"]; ok {
				loc, _ := parseZone(z.strs[0])
				tm = tm.In(loc)
			} else if !a.has("originalzone") {
				tm = tm.In(rt.in.Now.Location())
			}
			values = append(values, datePart(tm, part))
		}
		return rt.match(a, values, rt.strs(a.pos[2].strs))

	case "currentdate":
		part := strings.ToLower(rt.str(a.pos[0].strs[0]))
		tm := rt.in.Now
		if z, ok := a.tags["zone"]; ok {
			loc, _ := parseZone(z.strs[0])
			tm = tm.In(loc)
		}
		return rt.match(a, []string{datePart(tm, part)}, rt.strs(a.pos[1].strs))

	case "mailboxexists":
		for _, mb := range rt.strs(a.pos[0].strs) {
			if rt.in.MailboxExists == nil || !rt.in.MailboxExists(mb) {
				return false, nil
			}
		}
		return true, nil

	case "string":
		var values []string
		for _, s := range rt.strs(a.pos[0].strs) {
			// Empty strings count as absent for :count, RFC 5229 section 5.
			if s != "" || a.match != "count" {
				values = append(values, s)
			}
		}
		return rt.match(a, values, rt.strs(a.pos[1].strs))

	case "hasflag":
		var values []string
		if len(a.pos) == 2 {
			for _, name := range rt.strs(a.pos[0].strs) {
				values = append(values, splitFlags(rt.vars[strings.ToLower(name)])...)
			}
		} else {
			values = rt.flags
		}
		return rt.match(a, values, rt.strs(a.pos[len(a.pos)-1].strs))
	}
	return false, errorf(t.line, "unknown test %q", t.name)
}

func (rt *runtime) decode(s string) string {
	v, err := rt.dec.DecodeHeader(s)
	if err != nil {
		return s
	}
	return v
}

// addresses returns the "localpart@domain" addresses in a header value. Values
// that don't parse as an address list are split on commas, using the part in
// angle brackets if any, so tests still have something to compare against.
func (rt *runtime) addresses(v string) []string {
	p := mail.AddressParser{WordDecoder: rt.dec}
	if l, err := p.ParseList(v); err == nil {
		r := make([]string, len(l))
		for i, a := range l {
			r[i] = a.Address
		}
		return r
	}
	var r []string
	for _, s := range strings.Split(v, ",") {
		s = strings.TrimSpace(s)
		if i := strings.LastIndexByte(s, '<'); i >= 0 {
			s = strings.TrimSuffix(s[i+1:], ">")
		}
		if s != "" {
			r = append(r, s)
		}
	}
	return r
}

// parseAddress parses a plain address like alice@example.com, optionally with a
// display name, returning just the address.
func parseAddress(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil {
		return "", err
	}
	return a.Address, nil
}

func addressPart(addr, part string) string {
	switch part {
	case "localpart":
		if i := strings.LastIndexByte(addr, '@'); i >= 0 {
			return addr[:i]
		}
		return addr
	case "domain":
		if i := strings.LastIndexByte(addr, '@'); i >= 0 {
			return addr[i+1:]
		}
		return ""
	}
	return addr
}

// match evaluates the match type of a for values against keys.
func (rt *runtime) match(a args, values, keys []string) (bool, error) {
	switch a.match {
	case "count":
		n := strconv.Itoa(len(values))
		for _, k := range keys {
			if relational(a.comparator, a.relop, n, k) {
				return true, nil
			}
		}
		return false, nil
	case "value":
		for _, v := range values {
			for _, k := range keys {
				if relational(a.comparator, a.relop, v, k) {
					return true, nil
				}
			}
		}
		return false, nil
	}
	for _, v := range values {
		for _, k := range keys {
			switch a.match {
			case "is":
				if equal(a.comparator, v, k) {
					return true, nil
				}
			case "contains":
				if contains(a.comparator, v, k) {
					return true, nil
				}
			case "matches":
				if ok, captures := matches(a.comparator, v, k); ok {
					if rt.s.require["variables"] {
						rt.matchVars = captures
					}
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func parseZone(s string) (*time.Location, bool) {
	if len(s) != 5 || s[0] != '+' && s[0] != '-' {
		return nil, false
	}
	hh, err1 := strconv.Atoi(s[1:3])
	mm, err2 := strconv.Atoi(s[3:5])
	if err1 != nil || err2 != nil || hh > 23 || mm > 59 {
		return nil, false
	}
	offset := hh*3600 + mm*60
	if s[0] == '-' {
		offset = -offset
	}
	return time.FixedZone(s, offset), true
}

// datePart returns a date part, RFC 5260 section 4.2.
func datePart(t time.Time, part string) string {
	switch part {
	case "year":
		return fmt.Sprintf("%04d", t.Year())
	case "month":
		return fmt.Sprintf("%02d", int(t.Month()))
	case "day":
		return fmt.Sprintf("%02d", t.Day())
	case "date":
		return t.Format("2006-01-02")
	case "julian":
		// Modified Julian Day: days since 1858-11-17.
		y, m, d := t.Date()
		day := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		epoch := time.Date(1858, 11, 17, 0, 0, 0, 0, time.UTC)
		return strconv.FormatInt(int64(day.Sub(epoch)/(24*time.Hour)), 10)
	case "hour":
		return fmt.Sprintf("%02d", t.Hour())
	case "minute":
		return fmt.Sprintf("%02d", t.Minute())
	case "second":
		return fmt.Sprintf("%02d", t.Second())
	case "time":
		return t.Format("15:04:05")
	case "iso8601":
		return t.Format("2006-01-02T15:04:05-07:00")
	case "std11":
		return t.Format("Mon, 02 Jan 2006 15:04:05 -0700")
	case "zone":
		return t.Format("-0700")
	case "weekday":
		return strconv.Itoa(int(t.Weekday()))
	}
	return ""
}
