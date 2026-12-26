package permute

import (
	"regexp"
	"strings"
)

// ForbiddenTokens are constructs a Reddington candidate must never introduce:
// they bypass the compiler or bind to emulator-specific data windows.
var ForbiddenTokens = []string{"_emit", "__asm", ".byte", "naked", "__based"}

// ContainsForbidden returns the first forbidden token found in data, or "" if
// the data is clean.
func ContainsForbidden(data []byte) string {
	s := string(data)
	for _, tok := range ForbiddenTokens {
		if strings.Contains(s, tok) {
			return tok
		}
	}
	return ""
}

// edit describes one localised change to the line slice of a C file. Either a
// byte range of one line is replaced, or the whole line is replaced by
// fullLines (used for swaps and declaration splitting).
type edit struct {
	line        int
	span        int // number of existing lines replaced by fullLines (0 means 1)
	start, end  int
	replacement string
	fullLines   []string
}

func applyEdit(lines []string, e edit) []string {
	span := e.span
	if span == 0 {
		span = 1
	}
	if e.fullLines != nil {
		out := make([]string, 0, len(lines)-span+len(e.fullLines))
		out = append(out, lines[:e.line]...)
		out = append(out, e.fullLines...)
		out = append(out, lines[e.line+span:]...)
		return out
	}
	out := make([]string, len(lines))
	copy(out, lines)
	out[e.line] = lines[e.line][:e.start] + e.replacement + lines[e.line][e.end:]
	return out
}

var declRE = regexp.MustCompile(`^\s*(?:static\s+|extern\s+)?(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:int|char|short|long|float|double|void|s8|s16|s32|s64|u8|u16|u32|u64|f32|f64)\s+[A-Za-z_]\w*\s*(?:=[^;]*)?;$`)
var declPartsRE = regexp.MustCompile(`^\s*(?:(?:static|extern|const|volatile|unsigned|signed)\s+)*(?:int|char|short|long|float|double|void|s8|s16|s32|s64|u8|u16|u32|u64|f32|f64)\s+([A-Za-z_]\w*)\s*(?:=\s*(.+))?;\s*$`)
var literalInitRE = regexp.MustCompile(`^[-+]?(?:0[xX][0-9a-fA-F]+|[0-9]+|'[^']*')$`)
var identRE = regexp.MustCompile(`[A-Za-z_]\w*`)
var commutativeRE = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*([+*&|^])\s*([A-Za-z_]\w*)\b`)
var incRE = regexp.MustCompile(`\b([A-Za-z_]\w*)(\+\+|\s*\+=\s*1)\s*;`)
var cmpRE = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(<=|>=|==|!=|<|>)\s*([A-Za-z_]\w*)\b`)
var compoundRE = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*([+\-*/%&|^])\s*([^;]+?)\s*;`)
var hoistRE = regexp.MustCompile(`^(\s*)((?:static\s+|extern\s+)?(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:int|char|short|long|float|double|s8|s16|s32|s64|u8|u16|u32|u64|f32|f64))\s+([A-Za-z_]\w*)\s*=\s*([^;]+);$`)

var mirrorOperators = map[string]string{
	"<":  ">",
	">":  "<",
	"<=": ">=",
	">=": "<=",
	"==": "==",
	"!=": "!=",
}

// cleanLine reports whether a line may be rewritten at all.
func cleanLine(line string) bool { return ContainsForbidden([]byte(line)) == "" }

// pureDecl reports whether a declaration has no initialiser or only a literal
// initialiser. Such a declaration cannot observe another declaration, so
// swapping it with an adjacent pure declaration is meaning-preserving.
func pureDecl(line string) bool {
	m := declPartsRE.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	init := strings.TrimSpace(m[2])
	return init == "" || literalInitRE.MatchString(init)
}

// reorderDecls swaps adjacent independent declarations.
func reorderDecls(lines []string) []edit {
	var edits []edit
	for i := 0; i+1 < len(lines); i++ {
		if !cleanLine(lines[i]) || !cleanLine(lines[i+1]) {
			continue
		}
		if !declRE.MatchString(lines[i]) || !declRE.MatchString(lines[i+1]) {
			continue
		}
		if !pureDecl(lines[i]) || !pureDecl(lines[i+1]) {
			continue // an initialiser that computes something must keep its place
		}
		edits = append(edits, edit{line: i, span: 2, fullLines: []string{lines[i+1], lines[i]}})
	}
	return edits
}

// swapCommutative swaps the operands of an associative/commutative operator.
func swapCommutative(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) {
			continue
		}
		for _, m := range commutativeRE.FindAllStringSubmatchIndex(line, -1) {
			a := line[m[2]:m[3]]
			op := line[m[4]:m[5]]
			b := line[m[6]:m[7]]
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: b + " " + op + " " + a})
		}
	}
	return edits
}

// incForm toggles x++; and x += 1;.
func incForm(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) {
			continue
		}
		for _, m := range incRE.FindAllStringSubmatchIndex(line, -1) {
			name := line[m[2]:m[3]]
			form := strings.TrimSpace(line[m[4]:m[5]])
			replacement := name + "++;"
			if form == "++" {
				replacement = name + " += 1;"
			}
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: replacement})
		}
	}
	return edits
}

// mirrorCmp rewrites a < b as b > a (and likewise for the other comparisons).
func mirrorCmp(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) {
			continue
		}
		for _, m := range cmpRE.FindAllStringSubmatchIndex(line, -1) {
			a := line[m[2]:m[3]]
			op := line[m[4]:m[5]]
			b := line[m[6]:m[7]]
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: b + " " + mirrorOperators[op] + " " + a})
		}
	}
	return edits
}

// independentStatements reports whether two simple statements touch disjoint
// identifiers and contain no calls. Only then is swapping them safe: a call or
// a shared name would make the swap observable.
func independentStatements(a, b string) bool {
	if strings.Contains(a, "(") || strings.Contains(b, "(") {
		return false
	}
	ia := make(map[string]bool)
	for _, id := range identRE.FindAllString(a, -1) {
		ia[id] = true
	}
	for _, id := range identRE.FindAllString(b, -1) {
		if ia[id] {
			return false
		}
	}
	return true
}

// swapStmts swaps two adjacent simple statements (never declarations).
func swapStmts(lines []string) []edit {
	var edits []edit
	for i := 0; i+1 < len(lines); i++ {
		if !cleanLine(lines[i]) || !cleanLine(lines[i+1]) {
			continue
		}
		if !strings.HasSuffix(strings.TrimSpace(lines[i]), ";") || !strings.HasSuffix(strings.TrimSpace(lines[i+1]), ";") {
			continue
		}
		if declRE.MatchString(lines[i]) || declRE.MatchString(lines[i+1]) {
			continue
		}
		if !independentStatements(lines[i], lines[i+1]) {
			continue
		}
		edits = append(edits, edit{line: i, span: 2, fullLines: []string{lines[i+1], lines[i]}})
	}
	return edits
}

// compound rewrites x = x op y as x op= y.
func compound(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) {
			continue
		}
		for _, m := range compoundRE.FindAllStringSubmatchIndex(line, -1) {
			lhs := line[m[2]:m[3]]
			rhsBase := line[m[4]:m[5]]
			if rhsBase != lhs {
				continue
			}
			op := line[m[6]:m[7]]
			operand := line[m[8]:m[9]]
			edits = append(edits, edit{line: i, start: m[0], end: m[1], replacement: lhs + " " + op + "= " + operand + ";"})
		}
	}
	return edits
}

// hoistTemp splits an initialised declaration into a declaration and an
// assignment, keeping the freshly introduced name and its scope unchanged.
func hoistTemp(lines []string) []edit {
	var edits []edit
	for i, line := range lines {
		if !cleanLine(line) {
			continue
		}
		m := hoistRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		edits = append(edits, edit{line: i, fullLines: []string{
			m[1] + m[2] + " " + m[3] + ";",
			m[1] + m[3] + " = " + m[4] + ";",
		}})
	}
	return edits
}
