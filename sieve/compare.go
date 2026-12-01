package sieve

import (
	"strings"
	"unicode"
)

// Comparators, RFC 4790 and RFC 5051. Folding works per character, so ":matches"
// captures can be taken from the original value.

func foldRune(comparator string, r rune) rune {
	switch comparator {
	case "i;ascii-casemap":
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
	case "i;unicode-casemap":
		return unicode.ToLower(unicode.ToTitle(r))
	}
	return r
}

// runes returns the characters of s as compared by the comparator: octets for
// i;octet, unicode code points otherwise.
func runes(comparator, s string) []rune {
	if comparator == "i;octet" {
		r := make([]rune, len(s))
		for i := 0; i < len(s); i++ {
			r[i] = rune(s[i])
		}
		return r
	}
	return []rune(s)
}

func runesString(comparator string, r []rune) string {
	if comparator == "i;octet" {
		b := make([]byte, len(r))
		for i, c := range r {
			b[i] = byte(c)
		}
		return string(b)
	}
	return string(r)
}

func fold(comparator, s string) string {
	switch comparator {
	case "i;ascii-casemap", "i;unicode-casemap":
		return strings.Map(func(r rune) rune { return foldRune(comparator, r) }, s)
	}
	return s
}

func equal(comparator, a, b string) bool {
	if comparator == "i;ascii-numeric" {
		return compareNumeric(a, b) == 0
	}
	return fold(comparator, a) == fold(comparator, b)
}

func contains(comparator, a, b string) bool {
	return strings.Contains(fold(comparator, a), fold(comparator, b))
}

// relational compares value and key with the relational operator, RFC 5231.
func relational(comparator, op, value, key string) bool {
	var c int
	if comparator == "i;ascii-numeric" {
		c = compareNumeric(value, key)
	} else {
		c = strings.Compare(fold(comparator, value), fold(comparator, key))
	}
	switch op {
	case "gt":
		return c > 0
	case "ge":
		return c >= 0
	case "lt":
		return c < 0
	case "le":
		return c <= 0
	case "eq":
		return c == 0
	case "ne":
		return c != 0
	}
	return false
}

// compareNumeric compares the leading digits of a and b as numbers of any size. A
// string without leading digit is positive infinity, RFC 4790 section 9.1.1.
func compareNumeric(a, b string) int {
	num := func(s string) (string, bool) {
		n := 0
		for n < len(s) && isDigit(s[n]) {
			n++
		}
		if n == 0 {
			return "", false
		}
		s = strings.TrimLeft(s[:n], "0")
		return s, true
	}
	na, oka := num(a)
	nb, okb := num(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return 1
	case !okb:
		return -1
	case len(na) != len(nb):
		if len(na) < len(nb) {
			return -1
		}
		return 1
	}
	return strings.Compare(na, nb)
}

// matches matches value against a pattern with "*" and "?" wildcards and
// backslash escapes. On a match, it returns the match variables: the whole value,
// then the text matched by each wildcard. A "*" matches as little as possible,
// RFC 5229 section 3.2.
func matches(comparator, value, pattern string) (bool, []string) {
	v := runes(comparator, value)
	type item struct {
		wild rune // '*', '?' or 0 for a literal.
		c    rune
	}
	var p []item
	pr := runes(comparator, pattern)
	for i := 0; i < len(pr); i++ {
		switch pr[i] {
		case '*', '?':
			p = append(p, item{wild: pr[i]})
		case '\\':
			if i+1 < len(pr) {
				i++
			}
			p = append(p, item{c: foldRune(comparator, pr[i])})
		default:
			p = append(p, item{c: foldRune(comparator, pr[i])})
		}
	}

	// Positions that are known not to match, to keep matching polynomial.
	failed := map[[2]int]bool{}
	var spans [][2]int
	var match func(pi, vi int) bool
	match = func(pi, vi int) bool {
		state := [2]int{pi, vi}
		if failed[state] {
			return false
		}
		for pi < len(p) && p[pi].wild == 0 {
			if vi >= len(v) || foldRune(comparator, v[vi]) != p[pi].c {
				failed[state] = true
				return false
			}
			pi++
			vi++
		}
		if pi == len(p) {
			if vi != len(v) {
				failed[state] = true
			}
			return vi == len(v)
		}
		switch p[pi].wild {
		case '?':
			if vi < len(v) {
				spans = append(spans, [2]int{vi, vi + 1})
				if match(pi+1, vi+1) {
					return true
				}
				spans = spans[:len(spans)-1]
			}
		case '*':
			for end := vi; end <= len(v); end++ {
				spans = append(spans, [2]int{vi, end})
				if match(pi+1, end) {
					return true
				}
				spans = spans[:len(spans)-1]
			}
		}
		failed[state] = true
		return false
	}
	if !match(0, 0) {
		return false, nil
	}
	captures := []string{value}
	for _, s := range spans {
		captures = append(captures, runesString(comparator, v[s[0]:s[1]]))
	}
	return true, captures
}
