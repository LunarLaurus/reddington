package lift

import (
	"regexp"
	"slices"
	"strings"
)

// A lifted source says what the code does register by register. A person writes it with the arguments used where they
// are and with blocks for the forward branches, and an old compiler given that spelling often allocates the registers
// and lays the blocks out as the target has them. tidy rewrites a source that way; the gate decides which spelling is
// right.

var (
	fromArgument = regexp.MustCompile(`^\s*(r_e(?:bx|si|di)) = (a\d+);$`)
	ifGoto       = regexp.MustCompile(`^(\s*)if \((.*)\) goto (L[0-9a-f]+);$`)
)

// tidy returns text with the dialect's rewrites: register copies of arguments replaced by the arguments, and forward gotos
// turned into blocks.
// It returns text unchanged when neither applies.
func (d Dialect) tidy(text string) string {
	if d.Arguments {
		text = arguments(text)
	}
	if d.Blocks {
		text = plainTests(blocks(plainTests(text)))
	}
	return text
}

// arguments replaces a register variable that is only ever a copy of an argument by the argument.
func arguments(text string) string {
	for _, line := range strings.Split(text, "\n") {
		m := fromArgument.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, arg := m[1], m[2]
		written := regexp.MustCompile(`\b` + name + `\s*(?:(?:[-+*/|&^]|<<|>>)?=[^=]|\+\+|--)|(?:\+\+|--|&)\s*` + name + `\b`)
		if len(written.FindAllString(text, -1)) != 1 {
			continue
		}
		text = strings.Replace(text, line+"\n", "", 1)
		text = regexp.MustCompile(`\n\s*int `+name+`;`).ReplaceAllString(text, "")
		text = regexp.MustCompile(`\b`+name+`\b`).ReplaceAllString(text, arg)
	}
	return text
}

// blocks turns "if (c) goto L; body; L:;" into "if (!(c)) { body }" where nothing else jumps to L and the body holds
// no label, innermost first.
func blocks(text string) string {
	lines := strings.Split(text, "\n")
	for again := true; again; {
		again = false
		for i := len(lines) - 1; i >= 0; i-- {
			m := ifGoto.FindStringSubmatch(lines[i])
			if m == nil {
				continue
			}
			indent, cond, label := m[1], m[2], m[3]
			end := -1
			for j := i + 1; j < len(lines); j++ {
				if t := strings.TrimSpace(lines[j]); strings.HasSuffix(t, ":;") {
					if t == label+":;" {
						end = j
					}
					break
				}
			}
			if end < 0 || strings.Count(strings.Join(lines, "\n"), "goto "+label+";") != 1 {
				continue
			}
			body := make([]string, 0, end-i+1)
			body = append(body, indent+"if ("+negate(cond)+") {")
			for _, l := range lines[i+1 : end] {
				body = append(body, "    "+l)
			}
			body = append(body, indent+"}")
			lines = slices.Concat(lines[:i], body, lines[end+1:])
			again = true
			break
		}
	}
	return strings.Join(lines, "\n")
}

var (
	zeroTest = regexp.MustCompile(`\((char|short)\)(\w+) (!=|==) \((char|short)\)0\b`)
	notNot   = regexp.MustCompile(`!\((\w+)\)|!\((!\w+)\)`)
	oneNot   = regexp.MustCompile(`^!(\w+)$`)
)

// plainTests writes a test of a variable against zero, cast to the variable's own type, as the plain test.
func plainTests(text string) string {
	out := zeroTest.ReplaceAllStringFunc(text, func(found string) string {
		m := zeroTest.FindStringSubmatch(found)
		kind, name := m[1], m[2]
		if m[4] != kind || !regexp.MustCompile(`\b`+kind+` `+name+`\b`).MatchString(text) {
			return found
		}
		if m[3] == "==" {
			return "!" + name
		}
		return name
	})
	return notNot.ReplaceAllStringFunc(out, func(found string) string {
		m := notNot.FindStringSubmatch(found)
		if m[1] != "" {
			return "!" + m[1]
		}
		return found[len("!(!") : len(found)-1]
	})
}

// negate writes the opposite of a condition, without doubling a "!(...)".
func negate(cond string) string {
	if rest, ok := strings.CutPrefix(cond, "!("); ok && strings.HasSuffix(rest, ")") && balanced(rest[:len(rest)-1]) {
		return rest[:len(rest)-1]
	}
	if m := oneNot.FindStringSubmatch(cond); m != nil {
		return m[1]
	}
	return "!(" + cond + ")"
}

// balanced says whether no closing parenthesis comes before its opening one and all are closed.
func balanced(s string) bool {
	depth := 0
	for _, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth < 0 {
			return false
		}
	}
	return depth == 0
}
