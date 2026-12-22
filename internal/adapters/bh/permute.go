package bh

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"reddington/internal/engine"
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

// Generator produces deterministic, meaning-preserving C rewrites for one
// base tree. It is a candidate producer only; it never builds or verifies.
type Generator struct {
	kind     string
	rewrites []rewrite
	files    map[string][]byte
}

// NewPermute builds a permute generator over a snapshot of base. The map and
// its byte slices are copied so later caller mutations cannot change results.
func NewPermute(base map[string][]byte) *Generator {
	files := make(map[string][]byte, len(base))
	for path, data := range base {
		files[path] = append([]byte(nil), data...)
	}
	return &Generator{kind: "permute", rewrites: rewrites, files: files}
}

// Kind implements engine.Generator.
func (g *Generator) Kind() string {
	if g.kind == "" {
		return "permute"
	}
	return g.kind
}

// Generate returns the positions of the stable candidate order where
// pos%shardCount == shardIndex. It fails closed on invalid shards.
func (g *Generator) Generate(baseHash string, shardIndex, shardCount int) ([]engine.Candidate, error) {
	if shardCount <= 0 {
		return nil, fmt.Errorf("bh %s: shardCount must be positive, got %d", g.Kind(), shardCount)
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("bh %s: shardIndex %d out of range [0,%d)", g.Kind(), shardIndex, shardCount)
	}
	ordered := g.all(baseHash)
	out := make([]engine.Candidate, 0, len(ordered)/shardCount+1)
	for pos, c := range ordered {
		if pos%shardCount == shardIndex {
			out = append(out, c)
		}
	}
	return out, nil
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

// rewrite enumerates every eligible occurrence of one meaning-preserving
// transformation in a file, in source order.
type rewrite struct {
	name  string
	edits func(lines []string) []edit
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

// The fixed order is part of the shard contract: never reorder this slice.
var rewrites = []rewrite{
	{"reorder-decls", reorderDecls},
	{"swap-commutative", swapCommutative},
	{"inc-form", incForm},
	{"mirror-cmp", mirrorCmp},
	{"swap-stmts", swapStmts},
	{"compound", compound},
	{"hoist-temp", hoistTemp},
}

// all enumerates the full stable candidate list. It is unexported because
// callers must go through Generate so shard validation cannot be bypassed.
func (g *Generator) all(baseHash string) []engine.Candidate {
	tag := hashTag(baseHash)
	paths := make([]string, 0, len(g.files))
	for path := range g.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	var out []engine.Candidate
	for _, path := range paths {
		content := g.files[path]
		if ContainsForbidden(content) != "" {
			continue // a file with asm/emulation constructs is never rewritten
		}
		lines := strings.Split(string(content), "\n")
		safe := sanitise(path)
		rs := g.rewrites
		if rs == nil {
			rs = rewrites
		}
		for _, rw := range rs {
			for i, e := range rw.edits(lines) {
				source := strings.Join(applyEdit(lines, e), "\n")
				if ContainsForbidden([]byte(source)) != "" {
					continue // defence in depth: skip the candidate, never emit it
				}
				kind := g.Kind()
				out = append(out, engine.Candidate{
					Name:  fmt.Sprintf("%s-%s-%s-%s-%d", kind, tag, rw.name, safe, i),
					Kind:  kind,
					Files: map[string][]byte{path: []byte(source)},
				})
			}
		}
	}
	return out
}

func hashTag(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

func sanitise(path string) string {
	var b strings.Builder
	for _, r := range path {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

var _ engine.Generator = (*Generator)(nil)
