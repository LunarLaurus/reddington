// Package masm386 is the family of Microsoft's early 32-bit macro assembler, MASM386 5.NT, run as Anachron-R's native
// recompilation. It exists for the functions a program's authors wrote by hand in assembly, which no C compiler can be
// made to reproduce. Its objects are 32-bit OMF, read as the early 32-bit C family reads them.
//
// A source states instructions only. Every directive that would let it write bytes, pull in another file or move the
// location counter is refused, for the same reason a C source may not hold a byte array.
package masm386

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/family/msc386"
)

// Family is the 32-bit assembler family. The zero value is ready to use.
type Family struct{ msc386.Family }

// Name returns "masm386".
func (Family) Name() string { return "masm386" }

// Assembles marks an assembler: it has no preprocessor, and CheckSource stands in for the check of preprocessed text.
func (Family) Assembles() {}

// jumpTable is the one data directive a source may use: a table of the places a jump goes to, each named by a label, so
// that it holds no bytes of the writer's choosing.
var jumpTable = regexp.MustCompile(`(?i)^\s*dd\s+offset\s+[A-Za-z_@$?][A-Za-z0-9_@$?]*\s*$`)

// caseSwitch keeps the case of names, which the assembler otherwise folds to capitals. It is the one switch the family
// takes, and the one a scaffolded project records as its starting switches.
const caseSwitch = "/Ml"

// Args builds the argument list. The assembler reads "/" as the start of a switch, so paths are given with backslashes.
// /Ml is always passed; a copy in flags is not repeated.
func (Family) Args(_, obj, src, _ string, flags, _ []string) []string {
	back := func(p string) string { return strings.ReplaceAll(p, "/", `\`) }
	args := []string{caseSwitch}
	for _, f := range flags {
		if f != caseSwitch {
			args = append(args, f)
		}
	}
	return append(args, back(src)+","+back(obj)+";")
}

// CheckSwitches refuses every switch but /Ml, which Args passes in any case: no other changes what a source without data
// or conditionals assembles to.
func (Family) CheckSwitches(flags []string) error {
	for _, f := range flags {
		if f != caseSwitch {
			return fmt.Errorf("switch %q is not allowed: the assembler takes only %s", f, caseSwitch)
		}
	}
	return nil
}

// refused are the directives a source may not use. They are matched as whole words in any letter case, outside comments.
var refused = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_@$?.])(db|dw|dd|dq|dt|df|dp|dup|include|includelib|org|struc|struct|record|union|` +
	`irp|irpc|rept|macro|textequ|equ|align|even|if|ife|ifdef|ifndef|ifb|ifnb|ifidn|ifdif|else|elseif|endif|` +
	`typedef|catstr|substr|instr|sizestr|for|forc|while|repeat|exitm|goto|comment)` +
	`($|[^A-Za-z0-9_@$?])`)

// typedData is a line that defines data by a type name, as in "table dword 5" or "dword 5": a type name at the start of
// the line, after an optional name or label, and not as the operand size of an instruction ("mov eax, dword ptr [x]").
var typedData = regexp.MustCompile(`(?i)^\s*(?:[A-Za-z_@$?][A-Za-z0-9_@$?]*:?\s+)?` +
	`(byte|sbyte|word|sword|dword|sdword|fword|qword|tbyte|real4|real8|real10)(?:$|[^A-Za-z0-9_@$?])(.*)$`)

// codeOf cuts the comment from a line and returns the line as typed, and as it reads once the contents of quoted strings
// are blanked, so that a quoted ';' or '=' is neither a comment nor a directive.
func codeOf(line string) (raw, blanked string) {
	var quote byte
	out := []byte(line)
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			out[i] = ' '
		case c == '\'' || c == '"':
			quote = c
		case c == ';':
			return line[:i], string(out[:i])
		}
	}
	return line, string(out)
}

// CheckSource refuses a source that is not an assembly file or that holds one of the refused directives. It returns the
// finding in the words a refusal prints.
func (Family) CheckSource(path string, src []byte) error {
	if !strings.EqualFold(filepath.Ext(path), ".asm") {
		return fmt.Errorf("a source that is not an .asm file")
	}
	for n, text := range strings.Split(string(src), "\n") {
		raw, line := codeOf(text)
		if jumpTable.MatchString(raw) {
			continue
		}
		if strings.Contains(line, "=") {
			return fmt.Errorf("the directive %q on line %d", "=", n+1)
		}
		if m := refused.FindStringSubmatch(line); m != nil {
			return fmt.Errorf("the directive %q on line %d", strings.ToLower(m[2]), n+1)
		}
		if m := typedData.FindStringSubmatch(line); m != nil && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(m[2])), "ptr") {
			return fmt.Errorf("the data definition %q on line %d", strings.ToLower(m[1]), n+1)
		}
	}
	return nil
}
