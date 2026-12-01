package sieve

// The parser turns tokens into generic commands and tests, RFC 5228 section 8.2.
// Checking which commands, tests and arguments are allowed happens in compile.go.

type argKind byte

const (
	argTag argKind = iota
	argNumber
	argStrings // A single string or a string list.
)

type arg struct {
	kind   argKind
	tag    string   // For argTag.
	num    int64    // For argNumber.
	strs   []string // For argStrings.
	isList bool     // Whether strings were a bracketed list.
	line   int
}

type node struct {
	name  string // Lower case identifier.
	args  []arg
	tests []*node // For commands: zero or one test (if/elsif), for tests: allof/anyof/not.
	block []*node // Commands in the block for if/elsif/else, nil otherwise.
	line  int
}

// Nesting limits keep stack use bounded for hostile scripts.
const (
	maxBlockNesting = 32
	maxTestNesting  = 32
)

type parser struct {
	toks []token
	o    int
}

func parse(toks []token) ([]*node, error) {
	p := &parser{toks: toks}
	cmds, err := p.commands(0)
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tokEOF {
		return nil, errorf(t.line, "unexpected %s", describe(t))
	}
	return cmds, nil
}

func describe(t token) string {
	switch t.kind {
	case tokEOF:
		return "end of script"
	case tokIdentifier:
		return "identifier " + t.text
	case tokTag:
		return "tag :" + t.text
	case tokNumber:
		return "number"
	case tokString:
		return "string"
	}
	return "\"" + t.text + "\""
}

func (p *parser) peek() token {
	return p.toks[p.o]
}

func (p *parser) take() token {
	t := p.toks[p.o]
	if t.kind != tokEOF {
		p.o++
	}
	return t
}

func (p *parser) isPunct(s string) bool {
	t := p.peek()
	return t.kind == tokPunct && t.text == s
}

func (p *parser) expect(s string) error {
	t := p.take()
	if t.kind != tokPunct || t.text != s {
		return errorf(t.line, "expected %q, got %s", s, describe(t))
	}
	return nil
}

func (p *parser) commands(depth int) ([]*node, error) {
	var l []*node
	for p.peek().kind == tokIdentifier {
		cmd, err := p.command(depth)
		if err != nil {
			return nil, err
		}
		l = append(l, cmd)
	}
	return l, nil
}

func (p *parser) command(depth int) (*node, error) {
	t := p.take()
	n := &node{name: t.text, line: t.line}
	if err := p.arguments(n, 0); err != nil {
		return nil, err
	}
	if p.isPunct(";") {
		p.take()
		return n, nil
	}
	if !p.isPunct("{") {
		t := p.peek()
		return nil, errorf(t.line, "expected \";\" or block, got %s", describe(t))
	}
	if depth >= maxBlockNesting {
		return nil, errorf(t.line, "blocks nested too deeply")
	}
	p.take()
	block, err := p.commands(depth + 1)
	if err != nil {
		return nil, err
	}
	if err := p.expect("}"); err != nil {
		return nil, err
	}
	if block == nil {
		block = []*node{}
	}
	n.block = block
	return n, nil
}

// arguments parses arguments into n, followed by an optional test or test list.
func (p *parser) arguments(n *node, depth int) error {
	for {
		t := p.peek()
		switch {
		case t.kind == tokTag:
			p.take()
			n.args = append(n.args, arg{kind: argTag, tag: t.text, line: t.line})
		case t.kind == tokNumber:
			p.take()
			n.args = append(n.args, arg{kind: argNumber, num: t.num, line: t.line})
		case t.kind == tokString:
			p.take()
			n.args = append(n.args, arg{kind: argStrings, strs: []string{t.text}, line: t.line})
		case t.kind == tokPunct && t.text == "[":
			p.take()
			a := arg{kind: argStrings, isList: true, line: t.line}
			for {
				st := p.take()
				if st.kind != tokString {
					return errorf(st.line, "expected string in list, got %s", describe(st))
				}
				a.strs = append(a.strs, st.text)
				if p.isPunct(",") {
					p.take()
					continue
				}
				if err := p.expect("]"); err != nil {
					return err
				}
				break
			}
			n.args = append(n.args, a)
		default:
			goto tests
		}
	}

tests:
	if depth >= maxTestNesting {
		return errorf(n.line, "tests nested too deeply")
	}
	t := p.peek()
	if t.kind == tokIdentifier {
		test, err := p.test(depth + 1)
		if err != nil {
			return err
		}
		n.tests = []*node{test}
	} else if t.kind == tokPunct && t.text == "(" {
		p.take()
		for {
			test, err := p.test(depth + 1)
			if err != nil {
				return err
			}
			n.tests = append(n.tests, test)
			if p.isPunct(",") {
				p.take()
				continue
			}
			if err := p.expect(")"); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

func (p *parser) test(depth int) (*node, error) {
	t := p.take()
	if t.kind != tokIdentifier {
		return nil, errorf(t.line, "expected test, got %s", describe(t))
	}
	n := &node{name: t.text, line: t.line}
	if err := p.arguments(n, depth); err != nil {
		return nil, err
	}
	return n, nil
}
