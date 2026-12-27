package lift

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// returnStatement is a whole return statement; in a source whose ifs have braces, text may follow it safely.
var returnStatement = regexp.MustCompile(`\breturn\b[^;\n]*;`)

// mostReturns bounds the sources Endings rewrites: a source with more returns gives too many variants to be worth a try.
const mostReturns = 6

// DeadJumpIn says whether code holds a jump to the next instruction that this compiler wrote for a return with dead
// code behind it, so that Endings is worth trying.
func (d Dialect) DeadJumpIn(code []byte) bool {
	return d.DeadJump && bytes.Contains(code, []byte{0xeb, 0x00})
}

// Endings are the spellings of text that differ only in what follows its returns. Borland writes a jump to the next
// instruction for a return with dead code behind it, which no reading of the values shows, so each return is tried with it,
// then all of them. It is empty for a compiler without that habit.
func (d Dialect) Endings(text string) []string {
	if !d.DeadJump {
		return nil
	}
	at := returnStatement.FindAllStringIndex(text, -1)
	if len(at) > mostReturns {
		return nil
	}
	var out []string
	if end := fallsOff(text); end != "" {
		out = append(out, end)
	}
	if len(at) == 0 {
		return out
	}
	with := func(from, to int) string {
		out := text
		for i := to - 1; i >= from; i-- { // from the end, so that earlier places stay where they are
			end := at[i][1]
			out = out[:end] + fmt.Sprintf(" goto dead%d; dead%d:;", i, i) + out[end:]
		}
		return out
	}
	for i := range at {
		out = append(out, with(i, i+1))
	}
	if len(at) > 1 {
		out = append(out, with(0, len(at)))
	}
	return out
}

// valueHeader is the head of a function that gives a value, up to its name.
var valueHeader = regexp.MustCompile(`(?m)^(?:unsigned |signed )?(?:int|short|char|long)(?: \*)?((?: __\w+)? \*?fn_\w+\()`)

// fallsOff is text with "return;" and dead code at the end of the function, for a function that runs off its end: the jump
// of that return has no statement to be written after. A function typed with a value that returns none becomes void. It is
// empty where the body already ends in a return.
func fallsOff(text string) string {
	end := strings.LastIndex(text, "\n}")
	if end < 0 {
		return ""
	}
	body := strings.TrimRight(text[:end], " \t\n")
	last := body[strings.LastIndex(body, "\n")+1:]
	if strings.Contains(last, "return") {
		return ""
	}
	out := text[:end] + "\n    return; goto deadEnd; deadEnd:;" + text[end:]
	if valueHeader.MatchString(out) {
		if returnStatement.MatchString(text) {
			return "" // the other ways out give a value
		}
		out = valueHeader.ReplaceAllString(out, "void$1")
	}
	return out
}
