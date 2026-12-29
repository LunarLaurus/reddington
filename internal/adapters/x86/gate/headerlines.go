package gate

import (
	"regexp"
	"strings"
)

// HeaderLine is one function header of a source: the function's address, in the form Function.Address uses, and the state
// word of the line ("MATCH", "OPEN" or "STUB").
type HeaderLine struct {
	Address uint32
	State   string
}

// declaredLine is headerLine with the STUB state too: a stub is declared and never gated.
var declaredLine = regexp.MustCompile(`^//\s*(?:0x([0-9a-fA-F]{8})|([0-9a-fA-F]{1,4}):([0-9a-fA-F]{4}))\s+(MATCH|OPEN|STUB)\b`)

// HeaderLines returns every function header of a source, in the order of the lines.
func HeaderLines(source []byte) []HeaderLine {
	var out []HeaderLine
	for _, line := range strings.Split(string(source), "\n") {
		m := declaredLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		if address, ok := headerAddress(m); ok {
			out = append(out, HeaderLine{Address: address, State: m[4]})
		}
	}
	return out
}
