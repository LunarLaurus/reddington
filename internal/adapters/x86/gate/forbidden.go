package gate

import (
	"fmt"
	"strings"
)

// forbiddenWords are identifiers that let a source file place bytes directly instead of describing behaviour. A source
// containing any of them is refused before it is compiled. The match is on whole identifiers, so "plasma" is fine.
var forbiddenWords = []string{
	"_emit", "__emit__", "__asm", "_asm", "asm", "naked", "__naked", "__based", "_based", "__pragma", "_Pragma",
}

// forbiddenSubstrings are refused wherever they appear.
var forbiddenSubstrings = []string{".byte"}

// RefusedError reports a source that holds a forbidden token. The gate refuses it before compiling.
type RefusedError struct {
	// Token is what was found: a forbidden token, or a description of the unsafe construct.
	Token string
	// Detail is the file the finding is in, when it is known.
	Detail string
}

func (e *RefusedError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("source refused: %s contains %s", e.Detail, e.refusal())
	}
	return fmt.Sprintf("source refused: it contains %s", e.refusal())
}

func (e *RefusedError) refusal() string {
	if strings.HasPrefix(e.Token, "the ") || strings.HasPrefix(e.Token, "an ") || strings.HasPrefix(e.Token, "a ") {
		return e.Token
	}
	return fmt.Sprintf("the forbidden token %q", e.Token)
}

// ScanForbidden returns the first forbidden token in src, or "" when the source is clean. Comments and string literals
// are scanned too: the check is deliberately blunt.
func ScanForbidden(src []byte) string {
	text := string(src)
	for _, s := range forbiddenSubstrings {
		if strings.Contains(text, s) {
			return s
		}
	}
	for i := 0; i < len(text); {
		if !isIdentByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isIdentByte(text[j]) {
			j++
		}
		word := text[i:j]
		for _, bad := range forbiddenWords {
			if word == bad {
				return bad
			}
		}
		i = j
	}
	return ""
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
