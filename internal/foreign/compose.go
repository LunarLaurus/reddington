package foreign

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// composed matches what a decompiler writes for two values joined into one, and for a part cut out of one: the digits
// are the sizes in bytes, CONCAT<high><low> and SUB<whole><part>.
var composed = regexp.MustCompile(`^(CONCAT|SUB)([1-4])([1-4])$`)

var unsignedBytes = map[int]string{1: "unsigned char", 2: "unsigned short", 4: "unsigned int"}

// composition writes the joined and cut values as the shifts they are, and the three byte casts as word casts, which
// is what a compiler moves. What does not fit in 32 bits stays as it is, to be refused.
func composition(l []token) []token {
	var out []token
	for i := 0; i < len(l); i++ {
		t := l[i]
		if t.kind == 'a' && (t.text == "uint3" || t.text == "int3") {
			out = append(out, lex(map[string]string{"uint3": "unsigned int", "int3": "int"}[t.text])...)
			continue
		}
		m := composed.FindStringSubmatch(t.text)
		if m == nil || i+1 >= len(l) || l[i+1].text != "(" || member(l, i) {
			out = append(out, t)
			continue
		}
		end := closing(l, i+1)
		if end < 0 {
			out = append(out, t)
			continue
		}
		a := list(l[i+2 : end])
		x, y := int(m[2][0]-'0'), int(m[3][0]-'0')
		with := ""
		if len(a) == 2 {
			first, second := text(composition(a[0])), text(composition(a[1]))
			if m[1] == "CONCAT" {
				if x+y <= 4 {
					low := fmt.Sprintf("(unsigned int)(%s)(%s)", unsignedBytes[y], second)
					if y == 3 {
						low = fmt.Sprintf("((%s) & 0xffffff)", second)
					}
					with = fmt.Sprintf("(((unsigned int)(%s) << %d) | %s)", first, 8*y, low)
				}
			} else if n, err := strconv.ParseInt(second, 0, 32); err == nil && unsignedBytes[y] != "" {
				switch {
				case n != 0:
					with = fmt.Sprintf("((%s)((unsigned int)(%s) >> %d))", unsignedBytes[y], first, 8*n)
				case x != 4 || y == 4: // SUB41 and SUB42 of the low end are casts, which rewrite writes
					with = fmt.Sprintf("((%s)(%s))", unsignedBytes[y], first)
				}
			}
		}
		if with == "" {
			out = append(out, t)
			continue
		}
		out = append(out, lex(with)...)
		i = end
	}
	return out
}

// returns lists where each "return" of l is and where its ";" is.
func returns(l []token) [][2]int {
	var out [][2]int
	for i, t := range l {
		if t.text != "return" || t.kind != 'a' {
			continue
		}
		for j := i + 1; j < len(l); j++ {
			if l[j].text == ";" {
				out = append(out, [2]int{i, j})
				break
			}
		}
	}
	return out
}

// resultType is a result's type without the calling convention that stands with it.
func resultType(ret []token) string {
	var out []token
	for _, t := range ret {
		if !strings.HasPrefix(t.text, "__") || t.text == "__int64" {
			out = append(out, t)
		}
	}
	return text(out)
}

var byteTypes = map[string]bool{"char": true, "byte": true, "undefined1": true, "bool": true}

// byteResult finds a result that only the low byte of the register was set for, which a decompiler shows as a whole
// word or as a bool. It returns the body with its returns written for that, and the result type, "" when it stands.
func byteResult(ret string, body []token) ([]token, string) {
	l := append([]token(nil), body...)
	now := ""
	at := returns(l)
	for k := len(at) - 1; k >= 0; k-- { // from the end, so that the places before stay
		i, end := at[k][0], at[k][1]
		if i+2 < end && l[i+1].text == "CONCAT31" && l[i+2].text == "(" && closing(l, i+2) == end-1 {
			if a := list(l[i+3 : end-1]); len(a) == 2 {
				l = append(append(append(append([]token(nil), l[:i+1]...), lex("(char)("+text(a[1])+")")...), l[end]), l[end+1:]...)
				now = "char"
			}
		}
	}
	if now != "" {
		return l, now
	}
	switch ret {
	case "bool": // a byte handed back as it is loaded: a bool made of it would test it first
		for k := len(at) - 1; k >= 0; k-- {
			i := at[k][0]
			j := i + 1
			if j+2 < len(l) && l[j].text == "(" && l[j+1].text == "bool" && l[j+2].text == ")" {
				j += 3
			}
			if j+4 < len(l) && l[j].text == "*" && l[j+1].text == "(" && byteTypes[l[j+2].text] && l[j+3].text == "*" && l[j+4].text == ")" {
				l = append(append(append([]token(nil), l[:i+1]...), lex("*(char *)")...), l[j+5:]...)
				now = "char"
			}
		}
	case "int": // a result that is only ever 0 or 1 was set in the low byte far more often than in the whole register
		one := false
		for _, r := range at {
			v := ""
			if r[1] == r[0]+2 {
				v = l[r[0]+1].text
			}
			switch v {
			case "1", "true":
				one = true
			case "0", "false":
			default:
				return l, ""
			}
		}
		if one {
			now = "char"
		}
	}
	return l, now
}
