// Package foreign reads another project's decompiled C, such as Ghidra's output with names and types put in, and turns
// each function into a source of the shape that the permuter and the port take: one function, the declarations it
// needs, and names that say an address.
package foreign

import (
	"strings"
)

// token is a word, a number, a literal or a sign.
type token struct {
	text string
	kind byte // 'a' a name, '0' a number, '"' a literal, otherwise 's'
}

const signs3 = "<<= >>= ... "
const signs2 = "-> ++ -- << >> <= >= == != && || += -= *= /= %= &= |= ^= :: "

func letter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= '0' && c <= '9'
}

// lex splits a text, without its comments and preprocessor lines. "name@12", as a decorated name appears, is the name
// "name_at_12".
func lex(s string) []token {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#' || strings.HasPrefix(s[i:], "//"):
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += end + 4
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j+1, len(s))
			out = append(out, token{s[i:j], '"'})
			i = j
		case letter(c):
			j := i
			for j < len(s) && (letter(s[j]) || s[j] == '.' && c >= '0' && c <= '9') {
				j++
			}
			t := token{s[i:j], 'a'}
			if c >= '0' && c <= '9' {
				t.kind = '0'
			} else if j+1 < len(s) && s[j] == '@' && s[j+1] >= '0' && s[j+1] <= '9' {
				k := j + 1
				for k < len(s) && s[k] >= '0' && s[k] <= '9' {
					k++
				}
				t.text += "_at_" + s[j+1:k]
				j = k
			}
			out = append(out, t)
			i = j
		default:
			n := 1
			if i+3 <= len(s) && strings.Contains(signs3, s[i:i+3]+" ") {
				n = 3
			} else if i+2 <= len(s) && strings.Contains(signs2, s[i:i+2]+" ") {
				n = 2
			}
			out = append(out, token{s[i : i+n], 's'})
			i += n
		}
	}
	return out
}

// tight are the signs that stand without a space in front.
var tight = map[string]bool{")": true, "]": true, ",": true, ";": true}

func text(l []token) string {
	var b strings.Builder
	for i, t := range l {
		if i > 0 && !tight[t.text] && l[i-1].text != "(" && l[i-1].text != "[" && (t.text != "(" || l[i-1].kind != 'a') {
			b.WriteByte(' ')
		}
		b.WriteString(t.text)
		if t.text == ";" || t.text == "{" || t.text == "}" {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// closing is the index of the sign that closes the bracket at i, or -1.
func closing(l []token, i int) int {
	depth := 0
	for ; i < len(l); i++ {
		if l[i].kind != 's' {
			continue
		}
		switch l[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// list splits what stands between two brackets at its commas.
func list(l []token) [][]token {
	var out [][]token
	depth, from := 0, 0
	for i, t := range l {
		if t.kind != 's' {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				out = append(out, l[from:i])
				from = i + 1
			}
		}
	}
	if from < len(l) {
		out = append(out, l[from:])
	}
	return out
}

// member reports whether the name at i follows a dot or an arrow.
func member(l []token, i int) bool { return i > 0 && (l[i-1].text == "." || l[i-1].text == "->") }

func words(l []token) map[string]bool {
	out := map[string]bool{}
	for i, t := range l {
		if t.kind == 'a' && !member(l, i) {
			out[t.text] = true
		}
	}
	return out
}
