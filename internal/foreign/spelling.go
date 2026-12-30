package foreign

import "regexp"

// reserved are names that C leaves free and C++ does not. "this" is not among them: it is handled where its use is
// known.
var reserved = map[string]bool{"new": true, "delete": true, "class": true, "template": true, "operator": true,
	"private": true, "public": true, "friend": true}

// unreserve gives each name that C++ keeps for itself another one.
func unreserve(l []token) {
	for i, t := range l {
		if t.kind == 'a' && reserved[t.text] {
			l[i].text += "_"
		}
	}
}

// shifted is how a decompiler writes an absolute value, with or without the inner brackets.
var shifted = regexp.MustCompile(`\((\w+) \^ \(?(\w+) >> (?:0x1f|31)\)?\) - \((\w+) >> (?:0x1f|31)\)`)

// spelled writes what a compiler family has its own instructions for the way a programmer writes it. Borland has an
// intrinsic for an absolute value and one instruction for a count up or down, which the decompiler's longer forms do
// not compile to.
func spelled(family string, l []token) []token {
	var out []token
	for i := 0; i < len(l); i++ {
		if l[i].text == "+" && i+2 < len(l) && l[i+1].text == "-" && l[i+2].kind == '0' { // "+ -4" is "- 4"
			continue
		}
		out = append(out, l[i])
	}
	if family != "borland" {
		return out
	}
	for i := 0; i+5 < len(out); i++ { // x = x + 1; is x++;
		start := i == 0 || out[i-1].text == "{" || out[i-1].text == "}" || out[i-1].text == ";"
		if !start || out[i].kind != 'a' || out[i+1].text != "=" || out[i+2].text != out[i].text {
			continue
		}
		op, n := "", 0
		switch {
		case out[i+3].text == "+" && out[i+4].text == "1" && out[i+5].text == ";":
			op, n = "++", 6
		case out[i+3].text == "-" && out[i+4].text == "1" && out[i+5].text == ";":
			op, n = "--", 6
		}
		if op != "" {
			out = append(append(out[:i+1:i+1], token{op, 's'}, token{";", 's'}), out[i+n:]...)
		}
	}
	whole := text(out)
	changed := shifted.ReplaceAllStringFunc(whole, func(s string) string {
		m := shifted.FindStringSubmatch(s)
		if m[1] != m[2] || m[1] != m[3] {
			return s
		}
		return "__abs__(" + m[1] + ")"
	})
	if changed != whole {
		return lex(changed)
	}
	return out
}
