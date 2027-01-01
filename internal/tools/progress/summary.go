package progress

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/tools/headers"
)

// Part is the totals of one part of the exe's code, for example MFC.
type Part struct {
	Functions, Bytes int
	// Matched counts the header lines that say MATCH.
	Matched, MatchedBytes int
	// Passed and PassedBytes are those of them that the project's check passes; nil when there is no list of its failures.
	Passed, PassedBytes *int
}

// partKeys are the parts of the exe in the order the report gives them; "made" is a share of "program", not a part beside it.
var partKeys = []string{"program", "mfc", "runtime", "imports"}

// Parts holds the totals per part, plus "made".
type Parts map[string]Part

// Summary is the counts and the problems found.
type Summary struct {
	// unchecked are the functions only the gate's inline proof matches, which no header names.
	unchecked                        map[int]bool
	Matched, MatchedBytes, Open      int
	ProgramFunctions, ProgramBytes   int
	LibraryFunctions, ThunkFunctions int
	Percent                          float64
	Problems                         []string
	Parts                            Parts // only with tables/functions.csv
}

// Project is what the tool needs to know about the project it counts; the scaffold fills the same values into the script.
type Project struct {
	// Prefix is the file prefix of the main line, the `tl` of tl_00401000.cpp.
	Prefix string
	// LibraryStart and LibraryEnd bound the run-time library: functions below are the program's, above the end are import thunks.
	LibraryStart, LibraryEnd int
	// UnionMainLine walks the main line over the function starts of Ghidra and of the tables together. With the tables, the
	// headline is the program's own part either way, so this changes only which file problems are looked for.
	UnionMainLine bool
	// Labels and Basis come from .reddington/scaffold.toml.
	Labels map[string]string
	Basis  map[string]string
	// srcPath is the source folder as the report names it; empty means "src".
	srcPath string
}

// Labels of the parts, as the table of STATUS.md names them.
var defaultLabels = map[string]string{
	"program": "The program's own code",
	"mfc":     "Microsoft's MFC library",
	"runtime": "The compiler's run-time library",
	"imports": "Import thunks",
}

const (
	madeLabel = "of the program's own code: inline functions and those that the compiler writes"
)

var defaultBasis = map[string]string{"main": "contributor-claimed", "program": "contributor-claimed", "made": "contributor-claimed",
	"mfc": "contributor-claimed", "runtime": "contributor-claimed", "imports": "contributor-claimed"}

func (p *Project) label(key string) string {
	if l, ok := p.Labels[key]; ok && l != "" {
		return l
	}
	return defaultLabels[key]
}

func (p *Project) basis(key string) string {
	if b, ok := p.Basis[key]; ok {
		return b
	}
	return defaultBasis[key]
}

func (p *Project) fileVA(name string) (int, bool) {
	va, ok := headers.FileVA(p.Prefix, name)
	return int(va), ok
}

// gatedPatterns are the file names of the main line: .c and .cpp sources with the project's prefix.
func (p *Project) gatedPatterns() []string { return []string{p.Prefix + "_*.c", p.Prefix + "_*.cpp"} }

// gated says whether a file belongs to the main line: those that the maintainer's gate compiles today.
func (p *Project) gated(file string) bool {
	base := strings.ToLower(filepath.Base(file)) // the same on every system, and as the file-name rule that ignores case
	for _, pattern := range p.gatedPatterns() {
		if ok, _ := path.Match(strings.ToLower(pattern), base); ok {
			return true
		}
	}
	return false
}

// entry is a header line of a source file, or none.
type entry = headers.Entry

func name(e entry) string { return filepath.Base(e.Path) }

// dropSuperseded splits off the PREFIX_ADDRESS.cpp files whose one function also stands in a file that holds several
// functions. Such a function is counted once, in the larger file.
func (p *Project) dropSuperseded(entries []entry) (kept, old []entry) {
	return headers.DropSuperseded(p.Prefix, entries)
}

// openShort turns a MATCH line with fewer bytes than the function has into an OPEN one, and says so.
func openShort(entries []entry, code *CodeMap) ([]entry, []string) {
	sizes := map[int]int{}
	if code != nil {
		for _, f := range code.Functions {
			sizes[f.VA] = f.Size
		}
	}
	var out []entry
	var notes []string
	for _, e := range entries {
		if h := e.Header; h != nil && h.State == "MATCH" && h.HasSize && h.Size < sizes[int(h.VA)] {
			notes = append(notes, fmt.Sprintf("%s is not counted: 0x%08x says size=%d, the function has %d bytes",
				name(e), h.VA, h.Size, sizes[int(h.VA)]))
			c := *h
			c.State, c.Size, c.HasSize = "OPEN", 0, false
			e = entry{Path: e.Path, Header: &c}
		}
		out = append(out, e)
	}
	return out, notes
}

func intp(v int) *int { return &v }

// summarise counts matches and compares them with the program's own code. Problems are listed, never raised.
func (p *Project) summarise(entries []entry, ghidra []int, libraryStart int, code *CodeMap,
	extra ...lineExtra) Summary {
	starts := map[int]bool{}
	for _, a := range ghidra {
		starts[a] = true
	}
	var program, library, thunks []int
	for _, a := range ghidra {
		switch {
		case a < libraryStart:
			program = append(program, a)
		case a <= p.LibraryEnd:
			library = append(library, a)
		default:
			thunks = append(thunks, a)
		}
	}
	programBytes := 0
	if len(program) > 0 {
		programBytes = libraryStart - program[0]
	}
	known := map[int]Function{}
	if code != nil {
		for _, f := range code.Functions {
			known[f.VA] = f
		}
		starts = map[int]bool{}
		for va := range known {
			starts[va] = true
		}
		program, library, thunks, programBytes = nil, nil, nil, 0
		for _, f := range code.Functions {
			switch f.Part {
			case "program":
				program = append(program, f.VA)
				programBytes += f.Size
			case "runtime":
				library = append(library, f.VA)
			case "imports":
				thunks = append(thunks, f.VA)
			}
		}
	}
	var also lineExtra
	if len(extra) > 0 {
		also = extra[0]
	}
	caught := also.caught
	if code != nil {
		for _, f := range code.Functions {
			if f.Caught {
				caught = append(caught, f)
			}
		}
	}
	done := map[int]int{}
	failed := map[int]bool{}
	perFile := map[string]int{}
	for _, e := range entries {
		perFile[e.Path]++
	}
	var problems []string
	seen := map[int]string{}
	matched, matchedBytes, open := 0, 0, 0
	for _, e := range entries {
		n := name(e)
		h := e.Header
		if h == nil {
			problems = append(problems, n+": no header line (expected `// 0xVA MATCH flags=... size=N`)")
			continue
		}
		va := int(h.VA)
		if prev, dup := seen[va]; dup {
			problems = append(problems, fmt.Sprintf("%s: duplicate address 0x%08x (also in %s)", n, va, filepath.Base(prev)))
		}
		seen[va] = e.Path
		function, have := known[va]
		if !have && code != nil && code.Candidates[va] {
			continue // a start only weaker evidence found: a header may name one, and it is not counted
		}
		isLibrary := va >= libraryStart
		if have {
			isLibrary = function.Part == "runtime" || function.Part == "imports"
		}
		switch {
		case isLibrary:
			problems = append(problems, fmt.Sprintf("%s: 0x%08x is library code, not the program's own code", n, va))
		case !starts[va] && !also.candidates[va]:
			where := "the Ghidra list"
			if code != nil {
				where = "tables/functions.csv"
			}
			problems = append(problems, fmt.Sprintf("%s: 0x%08x is not a function start in %s", n, va, where))
		case have && h.HasSize && h.Size != function.Size && !spans(h, caught, function.Size):
			problems = append(problems, fmt.Sprintf("%s: 0x%08x says size=%d, tables/functions.csv says %d", n, va, h.Size, function.Size))
		}
		if fva, ok := p.fileVA(n); ok && perFile[e.Path] == 1 && fva != va {
			problems = append(problems, fmt.Sprintf("%s: the file name says 0x%s but the header says 0x%08x", n, hexOfName(p.Prefix, n), va))
		}
		own := !have || function.Part == "program" // a matched MFC function is counted with MFC
		if h.State == "MATCH" {
			if own {
				matched++
			}
			if !h.HasSize {
				problems = append(problems, n+": MATCH with no size (add `size=N`)")
			} else {
				// A catch block that the header's bytes hold was compared with the function, so it is matched too; where the
				// header's size takes it in, its bytes are counted with the block and not again with the function.
				parent := h.Size
				for _, c := range caught {
					if !reaches(h, c) {
						continue
					}
					if c.VA < va+h.Size {
						parent -= c.Size
					}
					done[c.VA] = c.Size
					if own {
						matched++
						matchedBytes += c.Size
					}
				}
				if own {
					matchedBytes += parent
				}
				done[va] = parent
				if code != nil && code.HasFails && len(code.Fails) > 0 && code.Fails[failKey{va, n}] {
					failed[va] = true
				}
			}
		} else if own && h.State == "OPEN" {
			open++
		}
	}
	unchecked := map[int]bool{} // inline functions the gate proves: the check does not check them
	if code != nil {
		var vas []int
		for va := range code.Inline {
			vas = append(vas, va)
		}
		sort.Ints(vas)
		for _, va := range vas {
			size := code.Inline[va]
			function, ok := known[va]
			if _, isDone := done[va]; isDone || !ok || function.Part != "program" || size != function.Size {
				continue
			}
			done[va] = size
			unchecked[va] = true
			matched++
			matchedBytes += size
		}
	}
	percent := 0.0
	if programBytes != 0 {
		percent = 100.0 * float64(matchedBytes) / float64(programBytes)
	}
	s := Summary{Matched: matched, MatchedBytes: matchedBytes, Open: open, ProgramFunctions: len(program), ProgramBytes: programBytes,
		LibraryFunctions: len(library), ThunkFunctions: len(thunks), Percent: percent, Problems: problems}
	if code != nil {
		merged := map[int]bool{}
		for va := range failed {
			merged[va] = true
		}
		for va := range unchecked {
			merged[va] = true
		}
		s.Parts = parts(code, done, merged)
		s.unchecked = unchecked
	}
	return s
}

// hexOfName is the address text in a name of the form PREFIX_ADDRESS.cpp, as written there.
func hexOfName(prefix, n string) string {
	m := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(prefix) + `_([0-9a-f]{8})\.(?:c|cpp)$`).FindStringSubmatch(n)
	return m[1]
}

func partOf(members []Function, done map[int]int, failed map[int]bool, hasList bool) Part {
	var hit []int
	for _, f := range members {
		if _, ok := done[f.VA]; ok {
			hit = append(hit, f.VA)
		}
	}
	bytes, doneBytes := 0, 0
	for _, f := range members {
		bytes += f.Size
	}
	for _, va := range hit {
		doneBytes += done[va]
	}
	part := Part{Functions: len(members), Bytes: bytes, Matched: len(hit), MatchedBytes: doneBytes}
	if hasList {
		good, goodBytes := 0, 0
		for _, va := range hit {
			if !failed[va] {
				good++
				goodBytes += done[va]
			}
		}
		part.Passed, part.PassedBytes = intp(good), intp(goodBytes)
	}
	return part
}

// parts are the totals per part of the exe, in the order of partKeys; "made" is a share of "program".
func parts(code *CodeMap, done map[int]int, failed map[int]bool) Parts {
	out := Parts{}
	for _, key := range partKeys {
		var members []Function
		for _, f := range code.Functions {
			if f.Part == key {
				members = append(members, f)
			}
		}
		out[key] = partOf(members, done, failed, code.HasFails)
	}
	var made []Function
	for _, f := range code.Functions {
		if f.Part == "program" && f.Made {
			made = append(made, f)
		}
	}
	out["made"] = partOf(made, done, failed, code.HasFails)
	return out
}

// lineExtra is what a count over a plain list of starts takes from the tables.
type lineExtra struct {
	// candidates are starts a header may name without a problem.
	candidates map[int]bool
	// caught are the catch blocks, which are matched with the function before them.
	caught []Function
}

// tableStarts gives what the main line takes from the tables besides the list: the starts below the run-time library that
// the map found itself, and the catch blocks there. The run-time library and the import thunks are no part of the line.
func (p *Project) tableStarts(ghidra []int, code *CodeMap) (added []int, caught []Function) {
	listed := map[int]bool{}
	for _, a := range ghidra {
		listed[a] = true
	}
	for _, f := range code.Functions {
		if f.Part == "runtime" || f.Part == "imports" || f.VA >= p.LibraryStart {
			continue
		}
		if f.Caught {
			caught = append(caught, f)
		}
		if !listed[f.VA] {
			listed[f.VA] = true
			added = append(added, f.VA)
		}
	}
	return added, caught
}

// MainLine returns the entries and the counts of the main line. Without the tables every file counts. With them, a function
// the tables name as run-time library or import thunk is left out, with its bytes, wherever the linker put it: Microsoft's
// linker places a static library's objects among the program's own, so 'below the run-time library' alone counts them. The
// starts only the tables hold are counted too (tableStarts). The counts are those of the program's own part (headline).
func (p *Project) MainLine(entries []entry, ghidra []int, code *CodeMap) ([]entry, Summary) {
	if code == nil {
		return entries, p.summarise(entries, ghidra, p.LibraryStart, nil)
	}
	if p.UnionMainLine {
		var gated []entry
		for _, e := range entries {
			if p.gated(e.Path) {
				gated = append(gated, e)
			}
		}
		set := map[int]bool{}
		for _, a := range ghidra {
			set[a] = true
		}
		for _, f := range code.Functions {
			set[f.VA] = true
		}
		var union []int
		for a := range set {
			union = append(union, a)
		}
		sort.Ints(union)
		return gated, p.headline(p.summarise(gated, union, p.LibraryStart, nil, lineExtra{candidates: code.Candidates}), entries, ghidra, code)
	}
	var gated []entry
	for _, e := range entries {
		if p.gated(e.Path) {
			gated = append(gated, e)
		}
	}
	library := map[int]int{}
	for _, f := range code.Functions {
		if (f.Part == "runtime" || f.Part == "imports") && f.VA < p.LibraryStart {
			library[f.VA] = f.Size
		}
	}
	var rest []int
	for _, a := range ghidra {
		if _, in := library[a]; !in {
			rest = append(rest, a)
		}
	}
	added, caught := p.tableStarts(ghidra, code)
	rest = append(rest, added...)
	sort.Ints(rest)
	summary := p.summarise(gated, rest, p.LibraryStart, nil, lineExtra{candidates: code.Candidates, caught: caught})
	return gated, p.headline(summary, entries, ghidra, code)
}

// headline replaces the counts of s with those of the program's own part of the code map: its functions, the sum of their
// sizes and the matches among them, from every source. Where the project lists its check's failures, only the matches the
// check passes count. Run-time library, import thunk and class library rows count only in their own parts, and the space
// between functions counts nowhere. The problems of s stay.
func (p *Project) headline(s Summary, entries []entry, ghidra []int, code *CodeMap) Summary {
	_, own, _ := p.OwnCode(entries, ghidra, code)
	part := own.Parts["program"]
	s.ProgramFunctions, s.ProgramBytes = part.Functions, part.Bytes
	s.Matched, s.MatchedBytes, s.Open = part.Matched, part.MatchedBytes, own.Open
	if part.Passed != nil {
		s.Matched, s.MatchedBytes = *part.Passed, *part.PassedBytes
		// The check does not look at a function only the gate proves inline, so `passed` holds none; the proof counts.
		for va := range own.unchecked {
			s.Matched, s.MatchedBytes = s.Matched+1, s.MatchedBytes+code.Inline[va]
		}
	}
	s.Parts = own.Parts
	s.Percent = 0
	if part.Bytes != 0 {
		s.Percent = 100.0 * float64(s.MatchedBytes) / float64(part.Bytes)
	}
	return s
}

// ownCode returns the entries and the counts by the tables: each function once, a function that is too short is open. And notes.
func (p *Project) OwnCode(entries []entry, ghidra []int, code *CodeMap) ([]entry, Summary, []string) {
	kept, old := p.dropSuperseded(entries)
	kept, notes := openShort(kept, code)
	var lead []string
	for _, e := range old {
		lead = append(lead, fmt.Sprintf("%s is not counted here, because a file with several functions holds 0x%08x too", name(e), e.Header.VA))
	}
	notes = append(lead, notes...)
	return kept, p.summarise(kept, ghidra, p.LibraryStart, code), append(notes, inlineNotes(code)...)
}

// inlineNotes says why a function of tables/inline.csv is not counted, for each that is not. The table also holds the type
// records the compiler wrote (@$xt$...), which the gate compares the same way; they are data, not function starts, and need no note.
func inlineNotes(code *CodeMap) []string {
	known := map[int]Function{}
	for _, f := range code.Functions {
		known[f.VA] = f
	}
	var vas []int
	for va := range code.Inline {
		vas = append(vas, va)
	}
	sort.Ints(vas)
	var notes []string
	for _, va := range vas {
		size := code.Inline[va]
		function, ok := known[va]
		switch {
		case !ok:
		case function.Part != "program":
			notes = append(notes, fmt.Sprintf("tables/inline.csv: 0x%08x is not the program's own code, so it is not counted", va))
		case size != function.Size:
			notes = append(notes, fmt.Sprintf("tables/inline.csv: 0x%08x was proved over %d bytes, the function has %d, so it is not counted", va, size, function.Size))
		}
	}
	return notes
}

// commas formats a number with thousands separators, as Python's {:,}.
func commas(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// TableRows is the table of STATUS.md, one text for each line.
func (p *Project) TableRows(own Summary, code *CodeMap) []string {
	counted := "MATCH in a header line"
	if len(code.Inline) > 0 {
		counted = "MATCH in a header line, or inline and proved by the gate"
	}
	out := []string{fmt.Sprintf("| part | functions | bytes | %s | of these `check.py` passes | figures |", counted), "|---|---|---|---|---|---|"}
	type labelled struct {
		key, label string
		part       Part
	}
	rowsOf := []labelled{{"program", p.label("program"), own.Parts["program"]}, {"made", madeLabel, own.Parts["made"]}}
	for _, k := range partKeys {
		if k != "program" {
			rowsOf = append(rowsOf, labelled{k, p.label(k), own.Parts[k]})
		}
	}
	for _, r := range rowsOf {
		share := ""
		if r.part.Bytes != 0 && r.part.Matched != 0 {
			share = fmt.Sprintf(" (%.2f percent)", float64(100*r.part.MatchedBytes)/float64(r.part.Bytes))
		}
		passed := "not recorded"
		if r.part.Passed != nil {
			passed = fmt.Sprintf("%s, %s bytes", commas(*r.part.Passed), commas(*r.part.PassedBytes))
		}
		out = append(out, fmt.Sprintf("| %s | %s | %s | %s, %s bytes%s | %s | %s |", r.label, commas(r.part.Functions), commas(r.part.Bytes),
			commas(r.part.Matched), commas(r.part.MatchedBytes), share, passed, p.basis(r.key)))
	}
	return out
}

var statusLine = regexp.MustCompile(`Matched functions:\s*(\d+),\s*([\d,]+)\s+bytes of(?: at most)?\s+([\d,]+)`)

// CheckStatus compares the `Matched functions: N, M bytes of at most D` line of STATUS.md with the computed numbers.
func CheckStatus(text string, s Summary) []string {
	m := statusLine.FindStringSubmatch(text)
	if m == nil {
		return []string{"STATUS.md has no `Matched functions: N, M bytes of at most D` line"}
	}
	num := func(t string) int {
		n, _ := strconv.Atoi(strings.ReplaceAll(t, ",", ""))
		return n
	}
	said := [3]int{num(m[1]), num(m[2]), num(m[3])}
	want := [3]int{s.Matched, s.MatchedBytes, s.ProgramBytes}
	if said == want {
		return nil
	}
	return []string{fmt.Sprintf("STATUS.md says %d functions, %d bytes of %d; the headers say %d functions, %d bytes of %d. "+
		"Write in STATUS.md: Matched functions: %d, %s bytes of at most %s (%.2f percent)", said[0], said[1], said[2], want[0], want[1], want[2],
		want[0], commas(want[1]), commas(want[2]), s.Percent)}
}

// CheckTable says which lines the table in STATUS.md lacks.
func CheckTable(text string, rows []string) []string {
	have := map[string]bool{}
	for _, l := range headers.Lines(text) {
		have[l] = true
	}
	var out []string
	for _, r := range rows {
		if !have[r] {
			out = append(out, "STATUS.md: the table under Count needs this line: "+r)
		}
	}
	return out
}
