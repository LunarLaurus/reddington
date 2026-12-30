package lift

import "strings"

// Spell returns text in words the compiler has: before bool, a value becomes 0 or 1 by two negations.
func (d Dialect) Spell(text string) string {
	if d.NoBool {
		return strings.ReplaceAll(text, "(bool)", "!!")
	}
	return text
}

// AsC returns a draft as C. ok is false for a source that needs C++: a member function or a class.
func AsC(text string) (string, bool) {
	out := strings.ReplaceAll(strings.ReplaceAll(text, `extern "C" `, ""), "(bool)", "!!")
	if strings.Contains(out, "::") || strings.Contains(out, "class ") || strings.Contains(out, "this") {
		return "", false
	}
	// C takes "..." only after a named parameter; "()" says the same of a function there
	return strings.ReplaceAll(out, "(...)", "()"), true
}
