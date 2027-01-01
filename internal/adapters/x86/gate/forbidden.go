package gate

import (
	"fmt"
	"strings"
)

// alwaysForbidden are identifiers that let a source file place bytes directly instead of describing behaviour. A source
// containing any of them is refused before it is compiled, whatever the compiler and the function. The match is on whole
// identifiers, so "plasma" is fine.
var alwaysForbidden = []string{"_emit", "__emit__", "naked", "__naked", "__pragma", "_Pragma"}

// asmWords open inline assembly. A file may hold them only when Policy.AllowAsm says so.
var asmWords = []string{"__asm", "_asm", "asm"}

// basedWords declare a based pointer. They are refused, except in the one form of based extern that stripBased takes out
// of a source when Policy.BasedExterns is set.
var basedWords = []string{"__based", "_based"}

// forbiddenSubstrings are refused wherever they appear.
var forbiddenSubstrings = []string{".byte"}

// ForcedAsmRule is the end of the refusal of inline assembly in a file with no sign of hand-written code. It follows the
// token found, for example "_asm in a function with no sign of hand-written code (forced assembly is not allowed)".
const ForcedAsmRule = " in a function with no sign of hand-written code (forced assembly is not allowed)"

// RefusedError reports a source that holds a forbidden token. The gate refuses it before compiling.
type RefusedError struct {
	// Token is what was found: a forbidden token, or a description of the unsafe construct.
	Token string
	// Detail is the file the finding is in, when it is known.
	Detail string
	// Rule is a whole sentence that names the rule broken, for a refusal that is about the function and not only the
	// token. When it is set, Error reports it in place of the token.
	Rule string
}

func (e *RefusedError) Error() string {
	if e.Rule != "" {
		if e.Detail != "" {
			return fmt.Sprintf("source refused: %s: %s", e.Detail, e.Rule)
		}
		return "source refused: " + e.Rule
	}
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

// Policy says which of the era's forms a scan of one file lets through. The zero value refuses every one.
type Policy struct {
	// AllowAsm lets __asm, _asm and asm through: the file is the source of functions that the gate itself finds hand
	// written in the target's bytes. Nothing the file says can set it.
	AllowAsm bool
	// BasedExterns takes the one allowed form of based extern out of the source before it is scanned (see stripBased).
	BasedExterns bool
	// Judged says the policy was made for this file by the gate, so a refusal of assembly names the rule (ForcedAsmRule).
	Judged bool
	// Header says the file is a header, which may name a library with #pragma comment (see libraryRe).
	Header bool
}

// ScanForbidden returns the first forbidden token in src, or "" when the source is clean. Comments and string literals
// are scanned too: the check is deliberately blunt. It allows nothing: see ScanForbiddenWith.
func ScanForbidden(src []byte) string {
	return ScanForbiddenWith(src, Policy{})
}

// ScanForbiddenWith is ScanForbidden with the forms that policy lets through. _emit, __emit__, naked, __naked, __pragma,
// _Pragma and .byte are refused whatever the policy says.
func ScanForbiddenWith(src []byte, policy Policy) string {
	if policy.BasedExterns {
		src, _ = stripBased(src)
	}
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
		i = j
		switch {
		case inList(alwaysForbidden, word), inList(basedWords, word):
			return word
		case inList(asmWords, word) && !policy.AllowAsm:
			return word
		}
	}
	return ""
}

// firstAsmWord returns the first inline assembly word of src, or "".
func firstAsmWord(src []byte) string {
	text := string(src)
	for i := 0; i < len(text); {
		if !isIdentByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isIdentByte(text[j]) {
			j++
		}
		if w := text[i:j]; inList(asmWords, w) {
			return w
		}
		i = j
	}
	return ""
}

func inList(list []string, word string) bool {
	for _, w := range list {
		if w == word {
			return true
		}
	}
	return false
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
