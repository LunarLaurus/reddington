package foreign

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	borrowedInline = regexp.MustCompile(`SBORROW2\((\w+),(\w+)\) (!=|==) (\w+) - (\w+) < 0`)
	borrowed       = regexp.MustCompile(`(?m)^( +)(\w+) = SBORROW2\((\w+),(\w+)\);\n +(\w+) = (\w+) (?:- |\+ -)(\w+);$`)
	carried        = regexp.MustCompile(`\bCARRY2\(([^(),]+),([^(),]+)\)`)
	stepped        = regexp.MustCompile(`\b(\w+) = \(([\w ]+?) __far \*\)CONCAT22\(\(\(int \*\)&(\w+)\)\[1\],\(([\w ]+?) \*\)(\w+) \+ (\w+)\);`)
	bytesJoined    = regexp.MustCompile(`\bCONCAT11\(((?:[^(),]|\((?:[^()]|\([^()]*\))*\))+),((?:[^(),]|\((?:[^()]|\([^()]*\))*\))+)\)`)
)

var compared = map[string]string{"!=": " < ", "==": " >= "}

// operators writes in C what the decompiler names after the processor's flags and register halves. A signed compare
// spelled as "borrow differs from sign" is the compare: the two locals then hold its two sides, when they are read in no
// other way.
func operators(body string) string {
	body = borrowedInline.ReplaceAllStringFunc(body, func(s string) string {
		m := borrowedInline.FindStringSubmatch(s)
		if m[1] != m[4] || m[2] != m[5] {
			return s
		}
		return m[1] + compared[m[3]] + m[2]
	})
	for _, m := range borrowed.FindAllStringSubmatch(body, -1) {
		flag, left, right, difference := m[2], m[3], m[4], m[5]
		if m[6] != left || m[7] != right {
			continue
		}
		test := regexp.MustCompile(`\b` + flag + ` (!=|==) ` + difference + ` < 0\b`)
		rest := test.ReplaceAllString(borrowed.ReplaceAllString(body, ""), "")
		reads := regexp.MustCompile(`\b(?:` + flag + `|` + difference + `)\b([ ]*(?:=[^=]|;))?`)
		other := false
		for _, r := range reads.FindAllStringSubmatch(rest, -1) {
			// A declaration or another assignment is not a read.
			other = other || r[1] == ""
		}
		if other {
			continue
		}
		body = strings.ReplaceAll(body, m[0], m[1]+flag+" = "+left+";\n"+m[1]+difference+" = "+right+";")
		body = test.ReplaceAllStringFunc(body, func(s string) string {
			return flag + compared[test.FindStringSubmatch(s)[1]] + difference
		})
	}
	body = stepped.ReplaceAllStringFunc(body, func(s string) string {
		m := stepped.FindStringSubmatch(s)
		if m[1] != m[3] || m[1] != m[5] || m[2] != m[4] {
			return s
		}
		return m[1] + " = " + m[1] + " + " + m[6] + ";"
	})
	body = carried.ReplaceAllString(body, "((unsigned)(${1}) + (unsigned)(${2}) < (unsigned)(${1}))")
	return bytesJoined.ReplaceAllString(body, "((unsigned)(unsigned char)(${1}) << 8 | (unsigned char)(${2}))")
}

var (
	highRead     = regexp.MustCompile(`\b(?:in|extraout)_DX(?:_\d+)?\b`)
	calledAlone  = regexp.MustCompile(`^( +)(?:(\w+) = )?(\([\w ]+ \*+\))?(\w+)(\(.*\));$`)
	sequenced    = regexp.MustCompile(`\b\w+ = \w+\((?:[^()]|\([^()]*\))*\),`)
	assignedHigh = regexp.MustCompile(`^( +)((?:in|extraout)_DX(?:_\d+)?) = (.*)$`)
	anyCall      = regexp.MustCompile(`\b\w+\(`)
	keyword      = map[string]bool{"if": true, "while": true, "switch": true, "for": true, "return": true}
	localsOpened = regexp.MustCompile(`(?m)^\{\n`)
)

// longCalls gives a call a long result where the decompiler, taking it for an int, then reads the high word out of DX
// that nothing set. It returns the body and the names of the functions so found.
func longCalls(body string) (string, map[string]bool) {
	long := map[string]bool{}
	if !highRead.MatchString(body) {
		return body, long
	}
	lines := strings.Split(body, "\n")
	count := 0
	for i := 0; i < len(lines); i++ {
		m := calledAlone.FindStringSubmatch(lines[i])
		if m == nil || keyword[m[4]] {
			continue
		}
		name := "lRet" + strconv.Itoa(count+1)
		read := false
		assignedTo := map[string]bool{}
		// The high word is this call's until the next call.
		for j := i + 1; j < len(lines); j++ {
			high := func(s string) string {
				return highRead.ReplaceAllStringFunc(s, func(r string) string {
					if assignedTo[r] {
						return r
					}
					return "(int)(" + name + " >> 16)"
				})
			}
			var replaced string
			if set := assignedHigh.FindStringSubmatch(lines[j]); set != nil {
				replaced = set[1] + set[2] + " = " + high(set[3])
				assignedTo[set[2]] = true
			} else if at := sequenced.FindStringIndex(lines[j]); at != nil {
				// A call in the middle of an expression: what is read after it is its own.
				replaced = high(lines[j][:at[0]]) + lines[j][at[0]:]
			} else {
				replaced = high(lines[j])
			}
			calls := false
			for _, c := range anyCall.FindAllString(lines[j], -1) {
				calls = calls || !keyword[strings.TrimSuffix(c, "(")]
			}
			// A statement that passes the high word on to a call still reads this call's.
			read = read || replaced != lines[j]
			lines[j] = replaced
			if calls {
				break
			}
		}
		if !read {
			continue
		}
		count++
		long[m[4]] = true
		assigned := m[1] + name + " = " + m[4] + m[5] + ";"
		if m[2] != "" {
			assigned += "\n" + m[1] + m[2] + " = " + m[3] + "(int)" + name + ";"
		}
		lines[i] = assigned
	}
	body = strings.Join(lines, "\n")
	if count == 0 {
		return body, long
	}
	// The register's own declaration goes when nothing reads it any more.
	for _, register := range highRead.FindAllString(body, -1) {
		declared := regexp.MustCompile(`(?m)^ +[\w ]+ ` + register + `;\n`)
		if rest := declared.ReplaceAllString(body, ""); !regexp.MustCompile(`\b` + register + `\b`).MatchString(rest) {
			body = rest
		}
	}
	var locals strings.Builder
	for n := 1; n <= count; n++ {
		locals.WriteString("  long lRet" + strconv.Itoa(n) + ";\n")
	}
	if at := localsOpened.FindStringIndex(body); at != nil {
		body = body[:at[1]] + locals.String() + body[at[1]:]
	}
	return body, long
}

// joinWords writes each CONCAT22, however its halves nest, as the long they make.
func joinWords(body string) string {
	const open = "CONCAT22("
	for from := len(body); ; {
		at := strings.LastIndex(body[:from], open)
		if at < 0 {
			return body
		}
		from = at
		depth, comma := 0, -1
	scan:
		for i := at + len(open); i < len(body); i++ {
			switch body[i] {
			case '(', '[':
				depth++
			case ']':
				depth--
			case ',':
				if depth == 0 {
					comma = i
				}
			case ')':
				if depth > 0 {
					depth--
					continue
				}
				if comma >= 0 {
					body = body[:at] + "((long)(" + body[at+len(open):comma] + ") << 16 | (unsigned)(" + body[comma+1:i] + "))" + body[i+1:]
				}
				break scan
			}
		}
	}
}

var (
	// wideOwn is a wider access than its own type of a local, a parameter or nameless data.
	wideOwn = regexp.MustCompile(`\b_((?:local|param|DAT)_\w+)\b`)
	onStack = regexp.MustCompile(`\bstack0x[0-9a-f]{4}\b`)
)

// stackNames declares a local for each place of the frame the decompiler found no variable at.
func stackNames(body string) string {
	at := localsOpened.FindStringIndex(body)
	if at == nil {
		return body
	}
	var locals strings.Builder
	seen := map[string]bool{}
	for _, name := range onStack.FindAllString(body, -1) {
		if !seen[name] {
			seen[name] = true
			locals.WriteString("  int " + name + ";\n")
		}
	}
	return body[:at[1]] + locals.String() + body[at[1]:]
}
