package sieve

import (
	"strings"
)

// Extensions lists the Sieve extensions (capabilities) this package implements,
// in the order ManageSieve announces them.
var Extensions = []string{
	"fileinto",
	"reject",
	"envelope",
	"copy",
	"body",
	"variables",
	"vacation",
	"relational",
	"imap4flags",
	"date",
	"mailbox",
	"comparator-i;ascii-numeric",
	"comparator-i;unicode-casemap",
}

func knownExtension(s string) bool {
	for _, e := range Extensions {
		if e == s {
			return true
		}
	}
	return false
}

// Script is a compiled script, safe for concurrent use by multiple deliveries.
type Script struct {
	require map[string]bool
	cmds    []*command
}

// Require returns whether the script requires extension ext.
func (s *Script) Require(ext string) bool {
	return s.require[ext]
}

type command struct {
	name string
	line int
	args args

	// For "if": the tests and blocks of the if and each elsif, plus the else block
	// at the end with a nil test.
	conds  []*test
	blocks [][]*command
}

type test struct {
	name  string
	line  int
	args  args
	tests []*test // For not, allof, anyof.
}

// args holds a command's or test's checked arguments.
type args struct {
	comparator string // Default "i;ascii-casemap".
	match      string // "is", "contains", "matches", "count" or "value".
	relop      string // For "count" and "value".
	addrPart   string // "all", "localpart" or "domain".
	tags       map[string]arg
	pos        []arg
}

func (a args) has(tag string) bool {
	_, ok := a.tags[tag]
	return ok
}

// tagSpec describes a tagged argument a command or test accepts.
type tagSpec struct {
	ext   string // Extension that must be required for this tag, "" for none.
	param int    // paramNone, paramNumber, paramString or paramList.
	group string // Tags in the same group exclude each other.
}

const (
	paramNone = iota
	paramNumber
	paramString // A single string.
	paramList   // A string list, or a single string.
)

type spec struct {
	ext        string // Extension that must be required, "" for core.
	test       bool
	comparator bool // Accepts :comparator and match types.
	addrPart   bool // Accepts address parts.
	tags       map[string]tagSpec
	pos        []int // Kinds of positional arguments, paramNumber, paramString or paramList.
	minPos     int   // If > 0, leading positional arguments are optional down to minPos.
}

var flagsTag = map[string]tagSpec{"flags": {"imap4flags", paramList, ""}}

var specs = map[string]spec{
	"stop":     {},
	"keep":     {tags: flagsTag},
	"discard":  {},
	"redirect": {tags: map[string]tagSpec{"copy": {"copy", paramNone, ""}}, pos: []int{paramString}},
	"fileinto": {ext: "fileinto", tags: map[string]tagSpec{
		"copy":   {"copy", paramNone, ""},
		"create": {"mailbox", paramNone, ""},
		"flags":  {"imap4flags", paramList, ""},
	}, pos: []int{paramString}},
	"reject": {ext: "reject", pos: []int{paramString}},
	"vacation": {ext: "vacation", tags: map[string]tagSpec{
		"days":      {"", paramNumber, ""},
		"subject":   {"", paramString, ""},
		"from":      {"", paramString, ""},
		"addresses": {"", paramList, ""},
		"mime":      {"", paramNone, ""},
		"handle":    {"", paramString, ""},
	}, pos: []int{paramString}},
	"set": {ext: "variables", tags: map[string]tagSpec{
		"lower":         {"", paramNone, "40"},
		"upper":         {"", paramNone, "40"},
		"lowerfirst":    {"", paramNone, "30"},
		"upperfirst":    {"", paramNone, "30"},
		"quotewildcard": {"", paramNone, "20"},
		"length":        {"", paramNone, "10"},
	}, pos: []int{paramString, paramString}},
	"setflag":    {ext: "imap4flags", pos: []int{paramString, paramList}, minPos: 1},
	"addflag":    {ext: "imap4flags", pos: []int{paramString, paramList}, minPos: 1},
	"removeflag": {ext: "imap4flags", pos: []int{paramString, paramList}, minPos: 1},

	"true":     {test: true},
	"false":    {test: true},
	"address":  {test: true, comparator: true, addrPart: true, pos: []int{paramList, paramList}},
	"envelope": {ext: "envelope", test: true, comparator: true, addrPart: true, pos: []int{paramList, paramList}},
	"header":   {test: true, comparator: true, pos: []int{paramList, paramList}},
	"exists":   {test: true, pos: []int{paramList}},
	"size": {test: true, tags: map[string]tagSpec{
		"over":  {"", paramNone, "size"},
		"under": {"", paramNone, "size"},
	}, pos: []int{paramNumber}},
	"body": {ext: "body", test: true, comparator: true, tags: map[string]tagSpec{
		"raw":     {"", paramNone, "transform"},
		"content": {"", paramList, "transform"},
		"text":    {"", paramNone, "transform"},
	}, pos: []int{paramList}},
	"date": {ext: "date", test: true, comparator: true, tags: map[string]tagSpec{
		"zone":         {"", paramString, "zone"},
		"originalzone": {"", paramNone, "zone"},
	}, pos: []int{paramString, paramString, paramList}},
	"currentdate": {ext: "date", test: true, comparator: true, tags: map[string]tagSpec{
		"zone": {"", paramString, "zone"},
	}, pos: []int{paramString, paramList}},
	"mailboxexists": {ext: "mailbox", test: true, pos: []int{paramList}},
	"string":        {ext: "variables", test: true, comparator: true, pos: []int{paramList, paramList}},
	"hasflag":       {ext: "imap4flags", test: true, comparator: true, pos: []int{paramList, paramList}, minPos: 1},
}

var matchTypes = map[string]string{
	"is":       "",
	"contains": "",
	"matches":  "",
	"count":    "relational",
	"value":    "relational",
}

var relops = map[string]bool{"gt": true, "ge": true, "lt": true, "le": true, "eq": true, "ne": true}

var comparators = map[string]string{
	"i;octet":           "",
	"i;ascii-casemap":   "",
	"i;ascii-numeric":   "comparator-i;ascii-numeric",
	"i;unicode-casemap": "comparator-i;unicode-casemap",
}

var dateParts = map[string]bool{
	"year": true, "month": true, "day": true, "date": true, "julian": true,
	"hour": true, "minute": true, "second": true, "time": true,
	"iso8601": true, "std11": true, "zone": true, "weekday": true,
}

// Parse parses and checks a script. The returned error is an Error for problems
// with the script.
func Parse(src string) (*Script, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	nodes, err := parse(toks)
	if err != nil {
		return nil, err
	}
	c := compiler{require: map[string]bool{}}
	s := &Script{require: c.require}
	s.cmds, err = c.commands(nodes, true)
	if err != nil {
		return nil, err
	}
	return s, nil
}

type compiler struct {
	require map[string]bool
}

func (c *compiler) commands(nodes []*node, top bool) ([]*command, error) {
	var l []*command
	requireAllowed := top
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		switch n.name {
		case "require":
			if !requireAllowed {
				return nil, errorf(n.line, "require must come before other commands")
			}
			if len(n.args) != 1 || n.args[0].kind != argStrings || len(n.tests) > 0 || n.block != nil {
				return nil, errorf(n.line, "require needs a string list")
			}
			for _, ext := range n.args[0].strs {
				if !knownExtension(ext) {
					return nil, errorf(n.line, "unsupported extension %q", ext)
				}
				c.require[ext] = true
			}
			continue

		case "if":
			cmd := &command{name: "if", line: n.line}
			for {
				if n.block == nil || len(n.args) > 0 {
					return nil, errorf(n.line, "%s needs a test and a block", n.name)
				}
				var t *test
				if n.name != "else" {
					if len(n.tests) != 1 {
						return nil, errorf(n.line, "%s needs a single test", n.name)
					}
					var err error
					t, err = c.test(n.tests[0])
					if err != nil {
						return nil, err
					}
				} else if len(n.tests) > 0 {
					return nil, errorf(n.line, "else cannot have a test")
				}
				block, err := c.commands(n.block, false)
				if err != nil {
					return nil, err
				}
				cmd.conds = append(cmd.conds, t)
				cmd.blocks = append(cmd.blocks, block)
				if n.name == "else" || i+1 >= len(nodes) || nodes[i+1].name != "elsif" && nodes[i+1].name != "else" {
					break
				}
				i++
				n = nodes[i]
			}
			l = append(l, cmd)

		case "elsif", "else":
			return nil, errorf(n.line, "%s without if", n.name)

		default:
			sp, ok := specs[n.name]
			if !ok || sp.test {
				return nil, errorf(n.line, "unknown command %q", n.name)
			}
			if n.block != nil || len(n.tests) > 0 {
				return nil, errorf(n.line, "%s cannot have a test or block", n.name)
			}
			a, err := c.args(n, sp)
			if err != nil {
				return nil, err
			}
			l = append(l, &command{name: n.name, line: n.line, args: a})
		}
		requireAllowed = false
	}
	return l, nil
}

func (c *compiler) test(n *node) (*test, error) {
	t := &test{name: n.name, line: n.line}
	switch n.name {
	case "not":
		if len(n.args) > 0 || len(n.tests) != 1 {
			return nil, errorf(n.line, "not needs a single test")
		}
	case "allof", "anyof":
		if len(n.args) > 0 || len(n.tests) == 0 {
			return nil, errorf(n.line, "%s needs a test list", n.name)
		}
	default:
		sp, ok := specs[n.name]
		if !ok || !sp.test {
			return nil, errorf(n.line, "unknown test %q", n.name)
		}
		if len(n.tests) > 0 {
			return nil, errorf(n.line, "%s cannot have tests", n.name)
		}
		var err error
		t.args, err = c.args(n, sp)
		if err != nil {
			return nil, err
		}
		return t, nil
	}
	for _, nt := range n.tests {
		st, err := c.test(nt)
		if err != nil {
			return nil, err
		}
		t.tests = append(t.tests, st)
	}
	return t, nil
}

func (c *compiler) need(ext string, line int, what string) error {
	if ext != "" && !c.require[ext] {
		return errorf(line, "%s needs require %q", what, ext)
	}
	return nil
}

func (c *compiler) args(n *node, sp spec) (args, error) {
	if err := c.need(sp.ext, n.line, n.name); err != nil {
		return args{}, err
	}
	a := args{tags: map[string]arg{}}
	groups := map[string]string{}
	l := n.args
	for len(l) > 0 && l[0].kind == argTag {
		t := l[0]
		l = l[1:]

		param := func(kind int) (arg, error) {
			if len(l) == 0 {
				return arg{}, errorf(t.line, "missing value for :%s", t.tag)
			}
			v := l[0]
			l = l[1:]
			switch kind {
			case paramNumber:
				if v.kind != argNumber {
					return arg{}, errorf(t.line, ":%s needs a number", t.tag)
				}
			case paramString:
				if v.kind != argStrings || v.isList && len(v.strs) != 1 {
					return arg{}, errorf(t.line, ":%s needs a string", t.tag)
				}
			case paramList:
				if v.kind != argStrings {
					return arg{}, errorf(t.line, ":%s needs a string list", t.tag)
				}
			}
			return v, nil
		}

		group := func(g string) error {
			if prev, ok := groups[g]; ok {
				return errorf(t.line, ":%s cannot be used with :%s", t.tag, prev)
			}
			groups[g] = t.tag
			return nil
		}

		if ext, ok := matchTypes[t.tag]; ok && sp.comparator {
			if err := c.need(ext, t.line, ":"+t.tag); err != nil {
				return args{}, err
			}
			if err := group("match"); err != nil {
				return args{}, err
			}
			a.match = t.tag
			if ext == "relational" {
				v, err := param(paramString)
				if err != nil {
					return args{}, err
				}
				op := strings.ToLower(v.strs[0])
				if !relops[op] {
					return args{}, errorf(t.line, "unknown relational operator %q", v.strs[0])
				}
				a.relop = op
			}
			continue
		}
		if t.tag == "comparator" && sp.comparator {
			if err := group("comparator"); err != nil {
				return args{}, err
			}
			v, err := param(paramString)
			if err != nil {
				return args{}, err
			}
			name := strings.ToLower(v.strs[0])
			ext, ok := comparators[name]
			if !ok {
				return args{}, errorf(t.line, "unknown comparator %q", v.strs[0])
			}
			if err := c.need(ext, t.line, "comparator "+name); err != nil {
				return args{}, err
			}
			a.comparator = name
			continue
		}
		if (t.tag == "all" || t.tag == "localpart" || t.tag == "domain") && sp.addrPart {
			if err := group("addrpart"); err != nil {
				return args{}, err
			}
			a.addrPart = t.tag
			continue
		}
		ts, ok := sp.tags[t.tag]
		if !ok {
			return args{}, errorf(t.line, "unknown tag :%s for %s", t.tag, n.name)
		}
		if err := c.need(ts.ext, t.line, ":"+t.tag); err != nil {
			return args{}, err
		}
		if ts.group != "" {
			if err := group(ts.group); err != nil {
				return args{}, err
			}
		}
		if _, ok := a.tags[t.tag]; ok {
			return args{}, errorf(t.line, "duplicate :%s", t.tag)
		}
		var v arg
		if ts.param != paramNone {
			var err error
			v, err = param(ts.param)
			if err != nil {
				return args{}, err
			}
		}
		a.tags[t.tag] = v
	}

	minPos := sp.minPos
	if minPos == 0 {
		minPos = len(sp.pos)
	}
	if len(l) < minPos || len(l) > len(sp.pos) {
		return args{}, errorf(n.line, "wrong number of arguments for %s", n.name)
	}
	// Optional leading positional arguments are left out.
	kinds := sp.pos[len(sp.pos)-len(l):]
	for i, v := range l {
		switch kinds[i] {
		case paramNumber:
			if v.kind != argNumber {
				return args{}, errorf(v.line, "%s needs a number", n.name)
			}
		case paramString:
			if v.kind != argStrings || v.isList && len(v.strs) != 1 {
				return args{}, errorf(v.line, "%s needs a string", n.name)
			}
		case paramList:
			if v.kind != argStrings {
				return args{}, errorf(v.line, "%s needs a string list", n.name)
			}
		}
	}
	a.pos = l

	if sp.comparator {
		if a.comparator == "" {
			a.comparator = "i;ascii-casemap"
		}
		if a.match == "" {
			a.match = "is"
		}
		// The numeric comparator only knows equality and ordering, RFC 4790 section 9.1.
		if a.comparator == "i;ascii-numeric" && (a.match == "contains" || a.match == "matches") {
			return args{}, errorf(n.line, "comparator i;ascii-numeric cannot be used with :%s", a.match)
		}
		if n.name == "body" && (a.match == "count" || a.match == "value") {
			return args{}, errorf(n.line, "body cannot be used with :%s", a.match)
		}
	}
	if sp.addrPart && a.addrPart == "" {
		a.addrPart = "all"
	}

	return a, c.check(n, a)
}

// check does command-specific checks on arguments.
func (c *compiler) check(n *node, a args) error {
	switch n.name {
	case "size":
		if !a.has("over") && !a.has("under") {
			return errorf(n.line, "size needs :over or :under")
		}
	case "date", "currentdate":
		part := a.pos[len(a.pos)-2].strs[0]
		if !dateParts[strings.ToLower(part)] {
			return errorf(n.line, "unknown date part %q", part)
		}
		if z, ok := a.tags["zone"]; ok {
			if _, ok := parseZone(z.strs[0]); !ok {
				return errorf(n.line, "bad zone %q, must be like +0100", z.strs[0])
			}
		}
	case "set":
		name := a.pos[0].strs[0]
		if !validVariableName(name) {
			return errorf(n.line, "bad variable name %q", name)
		}
	case "setflag", "addflag", "removeflag", "hasflag":
		if len(a.pos) == 2 {
			if !c.require["variables"] {
				return errorf(n.line, "variable name for %s needs require \"variables\"", n.name)
			}
			for _, name := range a.pos[0].strs {
				if !validVariableName(name) {
					return errorf(n.line, "bad variable name %q", name)
				}
			}
		}
	case "vacation":
		if v, ok := a.tags["days"]; ok && v.num < 0 {
			return errorf(n.line, "vacation :days cannot be negative")
		}
		if v, ok := a.tags["from"]; ok && !c.require["variables"] {
			if _, err := parseAddress(v.strs[0]); err != nil {
				return errorf(n.line, "bad vacation :from address %q", v.strs[0])
			}
		}
	case "redirect":
		if !c.require["variables"] {
			if _, err := parseAddress(a.pos[0].strs[0]); err != nil {
				return errorf(n.line, "bad redirect address %q", a.pos[0].strs[0])
			}
		}
	}
	return nil
}

func validVariableName(s string) bool {
	if s == "" || len(s) > maxVariableNameLen || !isAlpha(s[0]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlpha(s[i]) && !isDigit(s[i]) {
			return false
		}
	}
	return true
}
