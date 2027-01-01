package progress

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reddington/internal/tools/scores"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/tools/headers"
)

// siteKeys are the recorded values the report holds as `site`.
var siteKeys = []string{"id", "title", "publisher", "build", "rights", "owner", "prefix", "flags", "compiler", "exe"}

// schema is the version of the report's layout; a key is added with a new number only when a reader must tell.
const schema = 1

// Record is what the project recorded when it was scaffolded, and since: .reddington/scaffold.toml.
type Record map[string]any

// LoadRecord reads the record, or returns an empty one when the project has none.
func LoadRecord(path string) (Record, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the project's record
	if os.IsNotExist(err) {
		return Record{}, nil
	}
	if err != nil {
		return nil, err
	}
	var r Record
	if err := toml.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// Apply sets the run-time label and the figures' basis from the record and returns `site`, the values the page text needs.
func (p *Project) Apply(r Record) Obj {
	if l := str(r["runtime_label"]); l != "" {
		p.Labels = map[string]string{"runtime": l}
	}
	if b, ok := r["basis"].(map[string]any); ok {
		p.Basis = map[string]string{}
		for k, v := range b {
			if _, known := defaultBasis[k]; known {
				p.Basis[k] = str(v)
			}
		}
	}
	var site Obj
	for _, k := range siteKeys {
		if v := str(r[k]); v != "" {
			site = append(site, KV{k, v})
		}
	}
	return append(site, KV{"runtime_label", p.label("runtime")})
}

var bands = [][2]int{{1, 16}, {17, 32}, {33, 64}, {65, 128}, {129, 256}, {257, 512}, {513, 1024}, {1025, -1}}

func bandLabel(low, high int) string {
	if high < 0 {
		return fmt.Sprintf("%d+", low)
	}
	return fmt.Sprintf("%d-%d", low, high)
}

func (pt Part) obj() Obj {
	return Obj{{"functions", pt.Functions}, {"bytes", pt.Bytes}, {"matched", pt.Matched}, {"matched_bytes", pt.MatchedBytes},
		{"passed", pt.Passed}, {"passed_bytes", pt.PassedBytes}}
}

// Report builds the public progress report: counts, addresses and sizes, and with the tables also names. Never bytes.
func (p *Project) Report(everything []entry, ghidra []int, commit, generated string, code *CodeMap, queue []int, site Obj) Obj {
	entries, summary := p.MainLine(everything, ghidra, code)
	counted := entries // what the bands and the ranges count: the matches the headline does
	if code != nil {
		kept, _, _ := p.OwnCode(everything, ghidra, code)
		counted = nil
		for _, e := range kept {
			if e.Header != nil && code.HasFails && code.Fails[failKey{int(e.Header.VA), name(e)}] {
				continue
			}
			counted = append(counted, e)
		}
	}
	var program, library, thunks []int
	for _, a := range ghidra {
		switch {
		case a < p.LibraryStart:
			program = append(program, a)
		case a <= p.LibraryEnd:
			library = append(library, a)
		default:
			thunks = append(thunks, a)
		}
	}
	gaps := map[int]int{}
	for i, a := range program {
		next := p.LibraryStart
		if i+1 < len(program) {
			next = program[i+1]
		}
		gaps[a] = next - a
	}
	var caught []Function
	if code != nil { // the bands and the ranges count what the headline does: the program's own part, by function size
		program, gaps = nil, map[int]int{}
		for _, f := range code.Functions {
			if f.Part != "program" {
				continue
			}
			program = append(program, f.VA)
			gaps[f.VA] = f.Size
			if f.Caught {
				caught = append(caught, f)
			}
		}
		sort.Ints(program)
	}
	matched := map[int]int{}
	flagCounts := map[string]int{}
	for _, e := range counted {
		h := e.Header
		if h != nil && h.State == "MATCH" && h.HasSize {
			if _, in := gaps[int(h.VA)]; in {
				matched[int(h.VA)] = h.Size
				key := h.Flags
				if key == "" {
					key = "(not recorded)"
				}
				flagCounts[key]++
			}
		}
	}
	if code != nil { // a function the gate proves inline is matched with no header of its own
		for va, size := range code.Inline {
			if gap, in := gaps[va]; in && size == gap {
				matched[va] = size
			}
		}
	}
	// A catch block is matched with the function whose header reaches over it, and its bytes are counted once.
	for _, c := range caught {
		for _, e := range counted {
			h := e.Header
			if h == nil || h.State != "MATCH" || !reaches(h, c) {
				continue
			}
			if _, in := matched[int(h.VA)]; in && c.VA < int(h.VA)+h.Size {
				matched[int(h.VA)] -= c.Size
			}
			matched[c.VA] = c.Size
		}
	}
	var bandRows []any
	for _, b := range bands {
		total, hit, bytesTotal, bytesMatched := 0, 0, 0, 0
		for a, gap := range gaps {
			if gap >= b[0] && (b[1] < 0 || gap <= b[1]) {
				total++
				bytesTotal += gap
				if size, ok := matched[a]; ok {
					hit++
					bytesMatched += size
				}
			}
		}
		bandRows = append(bandRows, Obj{{"label", bandLabel(b[0], b[1])}, {"total", total}, {"matched", hit}, {"bytes_total", bytesTotal},
			{"bytes_matched", bytesMatched}})
	}
	type flagCount struct {
		flags string
		count int
	}
	var fc []flagCount
	for k, v := range flagCounts {
		fc = append(fc, flagCount{k, v})
	}
	sort.Slice(fc, func(i, j int) bool {
		if fc[i].count != fc[j].count {
			return fc[i].count > fc[j].count
		}
		return fc[i].flags < fc[j].flags
	})
	flagRows := []any{}
	for _, f := range fc {
		flagRows = append(flagRows, Obj{{"flags", f.flags}, {"count", f.count}})
	}
	var vas []int
	for va := range matched {
		vas = append(vas, va)
	}
	sort.Ints(vas)
	ranges := []any{}
	for _, va := range vas {
		ranges = append(ranges, []any{va, matched[va]})
	}
	programFunctions := len(program)
	if code != nil { // the tables name thunks and run-time code: the headline counts the main line's functions, as its bytes do
		programFunctions = summary.ProgramFunctions
	}
	pctFunctions := 0.0
	if programFunctions != 0 {
		pctFunctions = 100.0 * float64(summary.Matched) / float64(programFunctions)
	}
	first := func(list []int) int {
		if len(list) > 0 {
			return list[0]
		}
		return 0
	}
	overall := Obj{{"matched", summary.Matched}, {"matched_bytes", summary.MatchedBytes}, {"open", summary.Open},
		{"program_functions", programFunctions}, {"program_bytes", summary.ProgramBytes}, {"matched_pct_bytes", summary.Percent},
		{"matched_pct_functions", pctFunctions}}
	if site == nil {
		site = Obj{{"runtime_label", p.label("runtime")}}
	}
	data := Obj{{"schema", schema}, {"site", site}, {"generated", generated}, {"commit", commit}, {"overall", overall},
		{"bands", bandRows}, {"flags", flagRows}, {"ranges", ranges},
		{"regions", Obj{
			{"program", Obj{{"start", first(program)}, {"end", p.LibraryStart}, {"functions", len(program)}}},
			{"library", Obj{{"start", p.LibraryStart}, {"end", p.LibraryEnd}, {"functions", len(library)}}},
			{"thunks", Obj{{"start", first(thunks)}, {"functions", len(thunks)}}},
		}}}
	if code != nil {
		ownEntries, own, _ := p.OwnCode(everything, ghidra, code)
		overall = append(overall, KV{"basis", p.basis("main")})
		data.Set("overall", overall)
		var partRows []any
		for _, k := range partKeys {
			row := Obj{{"key", k}, {"label", p.label(k)}, {"basis", p.basis(k)}}
			partRows = append(partRows, append(row, own.Parts[k].obj()...))
		}
		data = append(data, KV{"parts", partRows})
		made := Obj{{"label", madeLabel}, {"basis", p.basis("made")}}
		data = append(data, KV{"made", append(made, own.Parts["made"].obj()...)})
		mods := p.moduleReport(ownEntries, code)
		modRows := make([]any, len(mods))
		for i, m := range mods {
			modRows[i] = m.obj()
		}
		data = append(data, KV{"modules", modRows})
		data = append(data, KV{"help", helpOrder(mods, queue)})
	}
	return data
}

var stateOf = map[string]int{"OPEN": 1, "MATCH": 2} // 0 is a function that nobody has started

// reportFunction is one function of a source file in the report: [address, size, state, name, class, our file].
type reportFunction struct {
	va, size, state     int
	name, owner, source string
}

func (f reportFunction) list() []any { return []any{f.va, f.size, f.state, f.name, f.owner, f.source} }

// functionRow is one function's row on a source file of the report, and the list that holds it.
type functionRow struct {
	list, row []any
	at        int
}

// functionRows are the function rows of every source file of the report.
func functionRows(data Obj) (rows []functionRow) {
	value, _ := data.Get("modules")
	mods, _ := value.([]any)
	for _, m := range mods {
		mod, _ := m.(Obj)
		found, _ := mod.Get("functions")
		list, _ := found.([]any)
		for i, f := range list {
			if row, ok := f.([]any); ok {
				rows = append(rows, functionRow{list, row, i})
			}
		}
	}
	return rows
}

// publishLimit is the largest file the project's publishing step takes (tools/publish_pages.py).
const publishLimit = 1024 * 1024

// dropEmptyTails shortens the function rows of a report that is too large to publish: the class and the source file that
// end a row are left off where they are empty, which a page reads the same way.
func dropEmptyTails(data Obj) {
	for _, row := range functionRows(data) {
		short := row.row
		for len(short) > 4 && len(short) <= 6 && short[len(short)-1] == "" {
			short = short[:len(short)-1]
		}
		row.list[row.at] = short
	}
}

// addStates adds how the functions stand to a report: the counts of the program's own code, and on the rows of the
// source files a seventh element, [kind, score, types unknown], for a function that has something to add to its state.
// Everything already in the report stays as it was.
func (p *Project) addStates(data Obj, all map[string]standing, program string, starts []string, own map[string]bool) Obj {
	mine := map[string]standing{}
	for key, s := range all {
		if own == nil || own[key] {
			mine[key] = s
		}
	}
	for _, row := range functionRows(data) {
		va, _ := row.row[0].(int)
		s, ok := all[scores.Key(program, "0x"+hex8(va))]
		if !ok || s.kind == kindNone && !s.types {
			continue
		}
		types := 0
		if s.types {
			types = 1
		}
		extra := []any{s.kind, s.score, types}
		if s.kind == kindPartial {
			extra = append(extra, s.lanes, s.subs) // the lanes of gate.LaneNames, then the parts of order
		}
		row.list[row.at] = append(row.row, extra)
	}
	return append(data, KV{"states", tally(mine, starts)})
}

// reportModule is one source file of the original, with its functions.
type reportModule struct {
	name, part                                 string
	sure                                       bool
	start, bytes, count, matched, matchedBytes int
	functions                                  []reportFunction
}

func (m reportModule) obj() Obj {
	fns := make([]any, len(m.functions))
	for i, f := range m.functions {
		fns[i] = f.list()
	}
	return Obj{{"name", m.name}, {"part", m.part}, {"sure", m.sure}, {"start", m.start}, {"bytes", m.bytes}, {"count", m.count},
		{"matched", m.matched}, {"matched_bytes", m.matchedBytes}, {"functions", fns}}
}

// moduleReport lists every source file with its functions, in the order of the parts and then of the addresses.
func (p *Project) moduleReport(entries []entry, code *CodeMap) []reportModule {
	ours := map[int]entry{}
	for _, e := range entries {
		if e.Header != nil {
			ours[int(e.Header.VA)] = e
		}
	}
	srcRoot := ""
	for _, e := range entries {
		for d := filepath.Dir(e.Path); ; d = filepath.Dir(d) {
			if filepath.Base(d) == "src" {
				srcRoot = d
				break
			}
			if parent := filepath.Dir(d); parent == d {
				break
			}
		}
		if srcRoot != "" {
			break
		}
	}
	type key struct{ part, module string }
	var order []key
	groups := map[key][]reportFunction{}
	for _, f := range code.Functions {
		e, have := ours[f.VA]
		source := ""
		if have && srcRoot != "" {
			rel, _ := filepath.Rel(srcRoot, e.Path)
			folder := p.srcPath
			if folder == "" {
				folder = "src"
			}
			source = folder + "/" + filepath.ToSlash(rel)
		}
		state := 0
		if have {
			state = stateOf[e.Header.State]
		} else if f.Caught {
			for _, o := range ours {
				if o.Header.State == "MATCH" && reaches(o.Header, f) {
					state = stateOf[o.Header.State]
				}
			}
		}
		k := key{f.Part, f.Module}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], reportFunction{f.VA, f.Size, state, f.Name, f.Owner, source})
	}
	var mods []reportModule
	for _, k := range order {
		rs := groups[k]
		m := reportModule{name: k.module, part: k.part, start: rs[0].va, count: len(rs), functions: rs}
		for _, r := range rs {
			m.bytes += r.size
			if r.state == 2 {
				m.matched++
				m.matchedBytes += r.size
			}
		}
		if known, ok := code.Modules[k.module]; ok {
			m.sure = known.Sure
		}
		mods = append(mods, m)
	}
	rank := func(part string) int {
		for i, k := range partKeys {
			if k == part {
				return i
			}
		}
		return len(partKeys)
	}
	sort.SliceStable(mods, func(i, j int) bool {
		if rank(mods[i].part) != rank(mods[j].part) {
			return rank(mods[i].part) < rank(mods[j].part)
		}
		return mods[i].start < mods[j].start
	})
	return mods
}

// helpOrder says which source files to work on, as indexes into the modules: in the order of the work queue, else smallest first.
func helpOrder(mods []reportModule, queue []int) Obj {
	place := map[int]int{}
	for n := len(queue) - 1; n >= 0; n-- {
		place[queue[n]] = n
	}
	var todo []int
	first, left := map[int]int{}, map[int]int{}
	for i, m := range mods {
		if m.part == "program" && m.name != "" && m.matched < m.count {
			todo = append(todo, i)
			f := len(queue)
			for _, fn := range m.functions {
				if n, ok := place[fn.va]; ok && n < f {
					f = n
				}
			}
			first[i] = f
			left[i] = m.bytes - m.matchedBytes
		}
	}
	sort.Slice(todo, func(a, b int) bool {
		i, j := todo[a], todo[b]
		if first[i] != first[j] {
			return first[i] < first[j]
		}
		if left[i] != left[j] {
			return left[i] < left[j]
		}
		return i < j
	})
	order := []any{}
	for _, i := range todo {
		order = append(order, i)
	}
	return Obj{{"from_queue", len(place) > 0}, {"order", order}}
}

// Documents lists the documents in docs/ as [path, title], for the links on the page.
func Documents(root string) ([]any, error) {
	files, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	out := []any{}
	for _, f := range files {
		text, err := headers.ReadText(f)
		if err != nil {
			return nil, err
		}
		base := filepath.Base(f)
		title := strings.TrimSuffix(base, filepath.Ext(base))
		for _, ln := range headers.Lines(text) {
			if strings.HasPrefix(ln, "# ") {
				title = strings.TrimSpace(strings.TrimLeft(ln, "# "))
				break
			}
		}
		out = append(out, []any{"docs/" + base, title})
	}
	return out, nil
}

// historyPoints is how many commits the history samples at most.
const historyPoints = 200

func git(root string, args ...string) string {
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output() //nolint:gosec // G204: git with fixed arguments
	if err != nil {
		return ""
	}
	return string(out)
}

// History gives [time, matched functions, matched bytes] for each commit on this branch that changed src/, oldest first,
// counted like the main line: the files src/PREFIX_*.c and .cpp. A function's size is the one known today, because early header lines
// had none. A function that is too short is not counted, as in the total. Empty outside a git checkout.
func (p *Project) History(root string, sizes map[int]int) []any {
	return p.history(root, []string{"src"}, sizes)
}

// history is History over the source folders a program has had, relative to root.
func (p *Project) history(root string, folders []string, sizes map[int]int) []any {
	var commits [][2]string
	log := append([]string{"log", "--first-parent", "--reverse", "--format=%H %cI", "--"}, folders...)
	for _, line := range headers.Lines(git(root, log...)) {
		if f := strings.Fields(line); len(f) == 2 {
			commits = append(commits, [2]string{f[0], f[1]})
		}
	}
	step := (len(commits) + historyPoints - 1) / historyPoints
	if step < 1 {
		step = 1
	}
	var picked [][2]string
	for i := len(commits) - 1; i >= 0; i -= step {
		picked = append(picked, commits[i])
	}
	points := []any{}
	var lastCount, lastBytes int
	for i := len(picked) - 1; i >= 0; i-- { // the newest commit is always there
		c := picked[i]
		found := map[int]bool{}
		grep := []string{"grep", "-hE", "^// *0x[0-9a-fA-F]{8} +MATCH", c[0], "--"}
		for _, pattern := range p.gatedPatterns() {
			for _, folder := range folders {
				grep = append(grep, folder+"/"+pattern)
			}
		}
		for _, line := range headers.Lines(git(root, grep...)) {
			h := headers.Parse(line)
			if h == nil {
				continue
			}
			size, known := sizes[int(h.VA)]
			if known && (!h.HasSize || h.Size >= size) {
				found[int(h.VA)] = true
			}
		}
		bytes := 0
		for va := range found {
			bytes += sizes[va]
		}
		if len(points) == 0 || lastCount != len(found) || lastBytes != bytes {
			points = append(points, []any{c[1], len(found), bytes})
			lastCount, lastBytes = len(found), bytes
		}
	}
	return points
}
