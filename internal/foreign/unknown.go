package foreign

import (
	"regexp"
	"sort"
)

// unknownValue matches what a decompiler writes for a value it cannot say where it came from: a register that the
// function reads without having set it, or one that a call leaves behind.
var unknownValue = regexp.MustCompile(`^(unaff_\w+|in_\w+|extraout\w*|stack0x\w+)$`)

// unknownCall matches what a decompiler writes as a call where C has no word for the operation: a flag of an addition,
// a value too wide for a word. A function stands in for it.
var unknownCall = regexp.MustCompile(`^(CONCAT\d+|SUB\d+|[SZ]EXT\d+|S?CARRY\d*|SBORROW\d*|NAN|ROUND|ABS|swi|halt_\w+)$`)

// lockMarks are what a decompiler writes around an instruction that locks the bus.
var lockMarks = map[string]bool{"LOCK": true, "UNLOCK": true}

// declareUnknown makes a first draft of a body that would be refused: each value without a source becomes a variable
// that nothing sets, and the marks around a locked instruction go. Such a draft cannot mean what the target means; it
// is a start for work by hand, never a match to be claimed without the gate.
// approximated says whether anything was stood in for.
func declareUnknown(body []token, locals map[string]bool) (out []token, calls []string, approximated bool) {
	var names []string
	for i := 0; i < len(body); i++ {
		t := body[i]
		if t.kind == 'a' && lockMarks[t.text] && i+3 < len(body) && body[i+1].text == "(" && body[i+2].text == ")" && body[i+3].text == ";" {
			i += 3
			approximated = true
			continue
		}
		if t.kind == 'a' && unknownValue.MatchString(t.text) && !member(body, i) && !locals[t.text] {
			locals[t.text] = true
			names = append(names, t.text)
		}
		if t.kind == 'a' && unknownCall.MatchString(t.text) && !member(body, i) && !locals[t.text] && i+1 < len(body) && body[i+1].text == "(" {
			locals[t.text] = true
			calls = append(calls, t.text)
		}
		out = append(out, t)
	}
	if len(names)+len(calls) == 0 || len(out) == 0 {
		return out, nil, approximated
	}
	sort.Strings(names)
	sort.Strings(calls)
	var declared []token
	for _, n := range names {
		declared = append(declared, lex("int "+n+";")...)
	}
	return append(append(append([]token(nil), out[0]), declared...), out[1:]...), calls, true
}
