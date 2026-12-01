package sieve

import (
	"fmt"
	"strconv"
	"strings"
)

// tokenKind is the type of a lexical token in a Sieve script, RFC 5228 section 8.1.
type tokenKind byte

const (
	tokEOF        tokenKind = iota
	tokIdentifier           // e.g. "fileinto"
	tokTag                  // e.g. ":contains", stored without the colon.
	tokNumber
	tokString // Quoted or multi-line, already unescaped.
	tokPunct  // One of: [ ] ( ) , ; { }
)

type token struct {
	kind tokenKind
	text string // Identifier, tag name (lower case), string value or punctuation.
	num  int64
	line int
}

// Error is a syntax or semantic error in a script, with the line where it was
// found. ManageSieve returns its text to the client in CHECKSCRIPT and PUTSCRIPT.
type Error struct {
	Line int
	Msg  string
}

func (e Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

func errorf(line int, format string, args ...any) Error {
	return Error{line, fmt.Sprintf(format, args...)}
}

// maxTokens bounds the work done for a script, scripts come from users.
const maxTokens = 50000

type lexer struct {
	s    string
	o    int
	line int
}

func lex(s string) ([]token, error) {
	l := &lexer{s: s, line: 1}
	var toks []token
	for {
		t, err := l.next()
		if err != nil {
			return nil, err
		}
		toks = append(toks, t)
		if t.kind == tokEOF {
			return toks, nil
		}
		if len(toks) > maxTokens {
			return nil, errorf(t.line, "script too complex")
		}
	}
}

func (l *lexer) peek() byte {
	if l.o < len(l.s) {
		return l.s[l.o]
	}
	return 0
}

// skip skips white space and comments.
func (l *lexer) skip() error {
	for l.o < len(l.s) {
		c := l.s[l.o]
		switch {
		case c == '\n':
			l.line++
			l.o++
		case c == ' ' || c == '\t' || c == '\r':
			l.o++
		case c == '#':
			for l.o < len(l.s) && l.s[l.o] != '\n' {
				l.o++
			}
		case c == '/' && strings.HasPrefix(l.s[l.o:], "/*"):
			start := l.line
			end := strings.Index(l.s[l.o+2:], "*/")
			if end < 0 {
				return errorf(start, "unterminated comment")
			}
			l.line += strings.Count(l.s[l.o:l.o+2+end], "\n")
			l.o += 2 + end + 2
		default:
			return nil
		}
	}
	return nil
}

func isAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func (l *lexer) word() string {
	start := l.o
	for l.o < len(l.s) && (isAlpha(l.s[l.o]) || isDigit(l.s[l.o])) {
		l.o++
	}
	return l.s[start:l.o]
}

func (l *lexer) next() (token, error) {
	if err := l.skip(); err != nil {
		return token{}, err
	}
	line := l.line
	if l.o >= len(l.s) {
		return token{kind: tokEOF, line: line}, nil
	}
	c := l.s[l.o]
	switch {
	case strings.IndexByte("[](),;{}", c) >= 0:
		l.o++
		return token{kind: tokPunct, text: string(c), line: line}, nil

	case c == ':':
		l.o++
		if !isAlpha(l.peek()) {
			return token{}, errorf(line, "bad tag")
		}
		return token{kind: tokTag, text: strings.ToLower(l.word()), line: line}, nil

	case isDigit(c):
		start := l.o
		for isDigit(l.peek()) {
			l.o++
		}
		v, err := strconv.ParseInt(l.s[start:l.o], 10, 64)
		if err != nil || v > 1<<40 {
			return token{}, errorf(line, "number too large")
		}
		// Quantifiers, RFC 5228 section 2.4.1.
		switch l.peek() {
		case 'K', 'k':
			v *= 1024
			l.o++
		case 'M', 'm':
			v *= 1024 * 1024
			l.o++
		case 'G', 'g':
			v *= 1024 * 1024 * 1024
			l.o++
		}
		return token{kind: tokNumber, num: v, line: line}, nil

	case c == '"':
		return l.quoted()

	case isAlpha(c):
		w := l.word()
		if strings.EqualFold(w, "text") && l.peek() == ':' {
			l.o++
			return l.multiline(line)
		}
		return token{kind: tokIdentifier, text: strings.ToLower(w), line: line}, nil
	}
	return token{}, errorf(line, "unexpected character %q", c)
}

// quoted reads a quoted string. A backslash escapes the next character, any
// other escape is the character itself, RFC 5228 section 2.4.2.
func (l *lexer) quoted() (token, error) {
	line := l.line
	l.o++
	var b strings.Builder
	for {
		if l.o >= len(l.s) {
			return token{}, errorf(line, "unterminated string")
		}
		c := l.s[l.o]
		l.o++
		switch c {
		case '"':
			return token{kind: tokString, text: crlf(b.String()), line: line}, nil
		case '\\':
			if l.o >= len(l.s) {
				return token{}, errorf(line, "unterminated string")
			}
			c = l.s[l.o]
			l.o++
		}
		if c == '\n' {
			l.line++
		}
		b.WriteByte(c)
	}
}

// multiline reads a "text:" string, ending with a line with a single dot. Lines
// starting with a dot have it doubled, RFC 5228 section 2.4.2.
func (l *lexer) multiline(line int) (token, error) {
	// Rest of the line may only have white space and a hash comment.
	for l.o < len(l.s) && (l.s[l.o] == ' ' || l.s[l.o] == '\t') {
		l.o++
	}
	if l.peek() == '#' {
		for l.o < len(l.s) && l.s[l.o] != '\n' {
			l.o++
		}
	}
	if l.peek() == '\r' {
		l.o++
	}
	if l.peek() != '\n' {
		return token{}, errorf(line, "expected line end after text:")
	}
	l.o++
	l.line++

	var b strings.Builder
	for {
		if l.o >= len(l.s) {
			return token{}, errorf(line, "unterminated multi-line string")
		}
		end := strings.IndexByte(l.s[l.o:], '\n')
		var ln string
		if end < 0 {
			ln = l.s[l.o:]
			l.o = len(l.s)
		} else {
			ln = l.s[l.o : l.o+end]
			l.o += end + 1
			l.line++
		}
		ln = strings.TrimSuffix(ln, "\r")
		if ln == "." {
			return token{kind: tokString, text: b.String(), line: line}, nil
		}
		ln = strings.TrimPrefix(ln, ".")
		b.WriteString(ln)
		b.WriteString("\r\n")
	}
}

// crlf makes all line endings in a quoted string CRLF, so values compare the same
// whatever line ending the script was uploaded with.
func crlf(s string) string {
	if !strings.Contains(s, "\n") {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}
