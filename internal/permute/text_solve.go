package permute

import (
	"regexp"
	"strconv"
	"strings"
)

// This file holds the transformations used by the solve:* generator profiles.
// Every transformation is a meaning-preserving C rewrite at line granularity:
// it must compile to the same observable behaviour as the line it replaces.
// The compile-and-compare gate still decides whether a candidate is a match;
// soundness here only prevents a byte-identical fakematch on changed meaning.

// solveDeclRE captures a scalar declaration with an initialiser. Group 2 is
// storage/qualifiers (dropped from the cast), group 3 is the base type (used
// verbatim as the cast type so signedness is preserved).
var solveDeclRE = regexp.MustCompile(`^(\s*)((?:(?:static|extern|const|volatile)\s+)*)((?:unsigned\s+|signed\s+)?(?:int|char|short|long|float|double|s8|s16|s32|s64|u8|u16|u32|u64|f32|f64))\s+([A-Za-z_]\w*)\s*=\s*([^;]+);\s*$`)

// explicitCast makes the conversion that an initialising assignment already
// performs explicit: `T x = expr;` becomes `T x = (T)(expr);`. The value and
// type are unchanged; only the point at which the compiler sees the cast moves.
func explicitCast(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) || strings.Contains(line, `"`) {
			continue
		}
		m := solveDeclRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		storage, typ, name, expr := m[2], m[3], m[4], strings.TrimSpace(m[5])
		if storage == "" && strings.HasPrefix(expr, "("+typ+")(") {
			continue // already explicit
		}
		edits = append(edits, edit{line: i, fullLines: []string{
			m[1] + storage + typ + " " + name + " = (" + typ + ")(" + expr + ");",
		}})
	}
	return edits
}

var (
	indexRE         = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]`)
	arrayDeclLineRE = regexp.MustCompile(`^\s*(?:(?:static|extern|const|volatile|unsigned|signed)\s+)*[A-Za-z_]\w*\s+[A-Za-z_]\w*\s*\[[^\]]*\]\s*(?:=[^;]*)?;\s*$`)
)

// indexToPointer rewrites a[i] as *(a + i). It is the same address expression;
// the two spellings can produce different MIPS addressing modes.
func indexToPointer(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) || strings.Contains(line, `"`) || arrayDeclLineRE.MatchString(line) {
			continue
		}
		for _, m := range indexRE.FindAllStringSubmatchIndex(line, -1) {
			base := line[m[2]:m[3]]
			index := line[m[4]:m[5]]
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: "*(" + base + " + " + index + ")"})
		}
	}
	return edits
}

var constDeclRE = regexp.MustCompile(`^\s*(?:static\s+)?const\s+[^;]*;\s*$`)

// reorderConst swaps two adjacent read-only declarations. Their storage order
// is the only thing that changes; independent constants keep their values.
func reorderConst(lines []string) []edit {
	var edits []edit
	for i := 0; i+1 < len(lines); i++ {
		if !cleanLine(lines[i]) || !cleanLine(lines[i+1]) {
			continue
		}
		if !constDeclRE.MatchString(lines[i]) || !constDeclRE.MatchString(lines[i+1]) {
			continue
		}
		edits = append(edits, edit{line: i, span: 2, fullLines: []string{lines[i+1], lines[i]}})
	}
	return edits
}

var (
	hexLitRE = regexp.MustCompile(`\b0[xX]([0-9a-fA-F]+)\b`)
	decLitRE = regexp.MustCompile(`\b([1-9][0-9]*)\b`)
)

// literalBase changes the base in which an integer literal is written. The
// parsed value, and therefore the literal's type and value, is identical.
func literalBase(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) || strings.Contains(line, `"`) || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range hexLitRE.FindAllStringSubmatchIndex(line, -1) {
			value, err := strconv.ParseUint(line[m[2]:m[3]], 16, 64)
			if err != nil || value > 0x7fffffff {
				continue
			}
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: strconv.FormatUint(value, 10)})
		}
		for _, m := range decLitRE.FindAllStringSubmatchIndex(line, -1) {
			value, err := strconv.ParseUint(line[m[2]:m[3]], 10, 64)
			if err != nil || value < 10 || value > 0x7fffffff {
				continue
			}
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: "0x" + strconv.FormatUint(value, 16)})
		}
	}
	return edits
}

var whileRE = regexp.MustCompile(`^(\s*)while\s*\((.*)\)\s*\{\s*$`)

// whileToFor rewrites `while (c) {` as `for (; c; ) {`. The loop has no
// initialiser or increment, so the execution is identical.
func whileToFor(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) || strings.Contains(line, `"`) {
			continue
		}
		m := whileRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		edits = append(edits, edit{line: i, fullLines: []string{m[1] + "for (; " + m[2] + "; ) {"}})
	}
	return edits
}

var (
	postIncForRE = regexp.MustCompile(`^(\s*for\s*\(.*;\s*)([A-Za-z_]\w*)\s*(\+\+|--)\s*(\)\s*\{?\s*)$`)
	preIncForRE  = regexp.MustCompile(`^(\s*for\s*\(.*;\s*)(\+\+|--)\s*([A-Za-z_]\w*)\s*(\)\s*\{?\s*)$`)
)

// loopIncrement toggles the increment clause of a for loop between i++ and
// ++i. The clause's value is discarded, so both forms are equivalent.
func loopIncrement(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) || strings.Contains(line, `"`) {
			continue
		}
		if m := postIncForRE.FindStringSubmatch(line); m != nil {
			edits = append(edits, edit{line: i, fullLines: []string{m[1] + m[3] + m[2] + m[4]}})
			continue
		}
		if m := preIncForRE.FindStringSubmatch(line); m != nil {
			edits = append(edits, edit{line: i, fullLines: []string{m[1] + m[3] + m[2] + m[4]}})
		}
	}
	return edits
}

var arrowRE = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*->\s*([A-Za-z_]\w*)`)

// arrowToDot rewrites p->f as (*p).f. The two access forms are defined to be
// identical; compilers can still schedule the dereference differently.
func arrowToDot(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) || strings.Contains(line, `"`) {
			continue
		}
		for _, m := range arrowRE.FindAllStringSubmatchIndex(line, -1) {
			ptr := line[m[2]:m[3]]
			field := line[m[4]:m[5]]
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: "(*" + ptr + ")." + field})
		}
	}
	return edits
}
