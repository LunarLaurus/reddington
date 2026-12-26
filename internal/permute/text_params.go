package permute

import (
	"regexp"
	"strings"
)

// headerRE is one line that declares or defines a static function: the text before the name, the name, the parameter
// list, and what follows (";", "{...", or nothing when the body opens on the next line).
var headerRE = regexp.MustCompile(`^(\s*static\s+[A-Za-z_][\w\s*]*?[\s*])([A-Za-z_]\w*)\s*\(([^()]*)\)(\s*(?:;|\{.*)?\s*)$`)

// paramRE is one named parameter: a type, then the name.
var paramRE = regexp.MustCompile(`^[A-Za-z_][\w\s*]*?[\s*]([A-Za-z_]\w*)$`)

// sideEffectRE finds an increment, a decrement or an assignment (not a comparison) in an argument.
var sideEffectRE = regexp.MustCompile(`\+\+|--|(^|[^=!<>])=($|[^=])`)

// argument is one comma-separated part of a list, kept with the white space around it.
type argument struct{ lead, core, trail string }

// splitList splits a parameter or argument list at its commas.
func splitList(s string) []argument {
	parts := strings.Split(s, ",")
	out := make([]argument, len(parts))
	for i, p := range parts {
		rest := strings.TrimLeft(p, " \t")
		core := strings.TrimRight(rest, " \t")
		out[i] = argument{p[:len(p)-len(rest)], core, rest[len(core):]}
	}
	return out
}

// joinSwapped joins the list with the cores of slots i and i+1 exchanged.
func joinSwapped(slots []argument, i int) string {
	cores := make([]string, len(slots))
	for k, s := range slots {
		cores[k] = s.core
	}
	cores[i], cores[i+1] = cores[i+1], cores[i]
	parts := make([]string, len(slots))
	for k, s := range slots {
		parts[k] = s.lead + cores[k] + s.trail
	}
	return strings.Join(parts, ",")
}

// call is one call of the function: where its argument list sits on its line.
type call struct {
	line, open, close int // the argument list is lines[line][open:close], inside the parentheses
}

// staticFunction is a static function whose every use the file shows: its header lines and its calls.
type staticFunction struct {
	headers []int // lines that declare or define it
	params  int
	calls   []call
}

// swapParams swaps two adjacent parameters of a static function, in its definition, every prototype and every call in
// the file, one edit per pair. A static function cannot be called from another file, so the file holds every use.
//
// Soundness: each call passes the same value to the same parameter name as before, so the body sees the same values.
// It is refused when any use is not a direct call on one line, when an argument could have a side effect (an increment,
// a decrement, an assignment or a call), since the order the arguments are evaluated in could then matter, and when a
// line holds a string or character literal or a forbidden construct.
func swapParams(lines []string) []edit {
	byName := map[string]*staticFunction{}
	var order []string
	for i, line := range lines {
		m := headerRE.FindStringSubmatch(line)
		if m == nil || strings.TrimSpace(m[3]) == "void" {
			continue
		}
		slots := splitList(m[3])
		ok := len(slots) >= 2
		for _, s := range slots {
			ok = ok && paramRE.MatchString(s.core)
		}
		if !ok {
			continue
		}
		f, seen := byName[m[2]]
		if !seen {
			f = &staticFunction{params: len(slots)}
			byName[m[2]] = f
			order = append(order, m[2])
		}
		if f.params != len(slots) {
			f.params = -1 // prototypes that disagree: leave it alone
		}
		f.headers = append(f.headers, i)
	}
	var edits []edit
	for _, name := range order {
		f := byName[name]
		if f.params < 2 || !usesAreCalls(lines, name, f) {
			continue
		}
		for pair := 0; pair+1 < f.params; pair++ {
			edits = append(edits, swapEdit(lines, f, pair))
		}
	}
	return edits
}

// usesAreCalls fills f.calls and reports whether every mention of name outside its headers is a direct call on one line
// with f.params arguments free of side effects, on lines that may be rewritten.
func usesAreCalls(lines []string, name string, f *staticFunction) bool {
	isHeader := map[int]bool{}
	for _, h := range f.headers {
		isHeader[h] = true
		if !cleanLine(lines[h]) || strings.ContainsAny(lines[h], `"'`) {
			return false
		}
	}
	nameRE := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	for i, line := range lines {
		for _, loc := range nameRE.FindAllStringIndex(line, -1) {
			if isHeader[i] {
				if loc[0] == headerRE.FindStringSubmatchIndex(line)[4] {
					continue // the header's own name
				}
				return false // a call in a one-line body: the header's rewrite would move it
			}
			if !cleanLine(line) || strings.ContainsAny(line, `"'`) {
				return false
			}
			rest := strings.TrimLeft(line[loc[1]:], " \t")
			if !strings.HasPrefix(rest, "(") {
				return false // its address is taken, or it is named some other way
			}
			open := len(line) - len(rest) + 1
			end := strings.IndexByte(line[open:], ')')
			if end < 0 {
				return false // a call over more than one line
			}
			args := line[open : open+end]
			if strings.ContainsAny(args, "()[]") || sideEffectRE.MatchString(args) {
				return false
			}
			if len(splitList(args)) != f.params {
				return false
			}
			f.calls = append(f.calls, call{i, open, open + end})
		}
	}
	return true
}

// swapEdit is the edit that swaps parameters pair and pair+1 in every header and every call.
func swapEdit(lines []string, f *staticFunction, pair int) edit {
	changed := map[int]string{}
	for _, h := range f.headers {
		idx := headerRE.FindStringSubmatchIndex(lines[h])
		line := lines[h]
		changed[h] = line[:idx[6]] + joinSwapped(splitList(line[idx[6]:idx[7]]), pair) + line[idx[7]:]
	}
	// Calls on one line are rewritten from the last to the first, so earlier positions stay valid.
	for k := len(f.calls) - 1; k >= 0; k-- {
		c := f.calls[k]
		line, ok := changed[c.line]
		if !ok {
			line = lines[c.line]
		}
		changed[c.line] = line[:c.open] + joinSwapped(splitList(line[c.open:c.close]), pair) + line[c.close:]
	}
	first, last := len(lines), -1
	for i := range changed {
		first, last = min(first, i), max(last, i)
	}
	full := append([]string(nil), lines[first:last+1]...)
	for i, line := range changed {
		full[i-first] = line
	}
	return edit{line: first, span: last - first + 1, fullLines: full}
}
