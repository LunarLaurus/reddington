package progress

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/tools/headers"
)

// Modules is .reddington/modules.toml: the programs of the game, written by `reddington-x86gate survey` and confirmed by a
// person.
type Modules map[string]any

// kindBinary is the kind of the product's own programs. A module file from before the rename says "game".
const kindBinary = "binary"

var (
	counted  = []string{kindBinary, "third-party", "launcher"} // kinds that get progress; a system file is listed, never counted
	optional = []string{"third-party", "launcher"}             // counted on their own and in the second total, never in the program's
)

// LoadModules reads the module file, or returns nil when the project has none.
func LoadModules(path string) (Modules, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the project's module file
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Modules
	if err := toml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, mod := range m.list() {
		if str(mod["kind"]) == "game" {
			mod["kind"] = kindBinary
		}
	}
	return m, nil
}

func (m Modules) list() []map[string]any {
	var out []map[string]any
	raw, _ := m["module"].([]any)
	for _, e := range raw {
		if t, ok := e.(map[string]any); ok {
			out = append(out, t)
		}
	}
	return out
}

// ModuleSources is a module's file name and the pattern of its sources.
type ModuleSources struct{ File, Sources string }

// Sources lists the modules that name their sources.
func (m Modules) Sources() []ModuleSources {
	var out []ModuleSources
	for _, mod := range m.list() {
		if sources := str(mod["sources"]); sources != "" {
			out = append(out, ModuleSources{str(mod["file"]), sources})
		}
	}
	return out
}

// TableModule is the module whose tables are `tables`: the one the main line and the parts count.
func (m Modules) TableModule(tables, root string) map[string]any {
	want, _ := filepath.Abs(tables)
	for _, mod := range m.list() {
		if t := str(mod["tables"]); t != "" {
			if got, _ := filepath.Abs(filepath.Join(root, t)); sameFile(got, want) {
				return mod
			}
		}
	}
	return nil
}

func sameFile(a, b string) bool {
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	if rb, err := filepath.EvalSymlinks(b); err == nil {
		b = rb
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

type headerRef struct {
	address string
	state   string
	size    int
	hasSize bool
	path    string
	asm     bool
}

// parseAny reads a header line of a 32-bit or a 16-bit program.
func parseAny(line string) (headerRef, bool) {
	if h := headers.Parse(line); h != nil {
		address := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "//"))[0]
		return headerRef{address: address, state: h.State, size: h.Size, hasSize: h.HasSize}, true
	}
	if h := headers.ParseSegmented(line); h != nil {
		return headerRef{address: h.Address, state: h.State, size: h.Size, hasSize: h.HasSize}, true
	}
	return headerRef{}, false
}

// asmPattern names the assembly sources that go with the sources `pattern` names: those of the same name in the same
// folder or in a folder below it, as src/simantw/asm beside src/simantw/*.c.
func asmPattern(pattern string) string {
	p := filepath.ToSlash(pattern)
	return path.Join(path.Dir(p), "**", strings.TrimSuffix(path.Base(p), path.Ext(p))+".asm")
}

// moduleHeaders gives every header line in the files `pattern` names below root, and in the assembly sources beside them;
// an address is `0x...` or, in a 16-bit program, `segment:offset`.
func moduleHeaders(root, pattern string) ([]headerRef, error) {
	files, err := headers.Glob(root, pattern)
	if err != nil {
		return nil, err
	}
	if headers.IsSource(pattern) {
		asm, err := headers.Glob(root, asmPattern(pattern))
		if err != nil {
			return nil, err
		}
		files = append(files, asm...)
	}
	sort.Strings(files)
	var out []headerRef
	for _, f := range files {
		text, err := headers.ReadText(f)
		if err != nil {
			return nil, err
		}
		asm := strings.EqualFold(filepath.Ext(f), ".asm")
		for _, line := range headers.Lines(text) {
			if asm {
				line = headers.FromAsm(line)
			}
			if h, ok := parseAny(line); ok {
				h.path, h.asm = f, asm
				out = append(out, h)
			}
		}
	}
	return out, nil
}

func sumSizes(hs []headerRef) int {
	n := 0
	for _, h := range hs {
		n += h.size
	}
	return n
}

// addressKey is an address of a header line as the gate prints it: `segment:offset` packs into segment << 16 | offset.
func addressKey(text string) int {
	if seg, off, ok := strings.Cut(text, ":"); ok {
		s, _ := strconv.Atoi(seg)
		o, _ := strconv.ParseInt(off, 16, 64)
		return s<<16 | int(o)
	}
	v, _ := strconv.ParseInt(strings.TrimPrefix(text, "0x"), 16, 64)
	return int(v)
}

// gateTable reads a gate table written by `reddington-x86gate regress --csv`: the run's comment line, and each function's row
// by address.
func gateTable(path string) (string, map[int]Row, error) {
	text, err := headers.ReadText(path)
	if err != nil {
		return "", nil, err
	}
	run := ""
	for _, ln := range headers.Lines(text) {
		if strings.HasPrefix(ln, "#") {
			run = strings.TrimSpace(strings.TrimLeft(ln, "# "))
			break
		}
	}
	rs, err := rows(path)
	if err != nil {
		return "", nil, err
	}
	table := map[int]Row{}
	for _, r := range rs {
		if r["address"] != "" {
			va, err := parseInt(r["address"], 16)
			if err != nil {
				return "", nil, err
			}
			table[va] = r
		}
	}
	return run, table, nil
}

type libRange struct {
	segment int // -1 when the range is in a PE
	start   int
	bytes   int
}

// libraryRange reads a library range of the module file: `start` and `end` are addresses as in the header lines,
// `segment:offset` in one segment of a 16-bit program or `0x...` in a PE, the end not included.
func libraryRange(r map[string]any) (libRange, error) {
	parse := func(text string) (int, int, error) {
		if seg, off, ok := strings.Cut(text, ":"); ok {
			s, err := strconv.Atoi(seg)
			if err != nil {
				return 0, 0, err
			}
			o, err := strconv.ParseInt(off, 16, 64)
			return s, int(o), err
		}
		v, err := strconv.ParseInt(strings.TrimPrefix(text, "0x"), 16, 64)
		return -1, int(v), err
	}
	seg, start, err := parse(str(r["start"]))
	if err != nil {
		return libRange{}, err
	}
	segEnd, end, err := parse(str(r["end"]))
	if err != nil {
		return libRange{}, err
	}
	if seg != segEnd || end < start {
		return libRange{}, fmt.Errorf("library range %s to %s: the end must follow the start in one segment", str(r["start"]), str(r["end"]))
	}
	return libRange{seg, start, end - start}, nil
}

func anyInt(v any) (int, bool) {
	switch x := v.(type) {
	case int64:
		return int(x), true
	case int:
		return x, true
	}
	return 0, false
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// passThrough turns a decoded TOML value into report JSON. A table keeps the order of the keys it is given in `first`, then the
// others by name, because the decoder does not keep the order of the file.
func passThrough(v any, first ...string) any {
	switch x := v.(type) {
	case map[string]any:
		var o Obj
		done := map[string]bool{}
		for _, k := range first {
			if val, ok := x[k]; ok {
				o = append(o, KV{k, passThrough(val)})
				done[k] = true
			}
		}
		var rest []string
		for k := range x {
			if !done[k] {
				rest = append(rest, k)
			}
		}
		sort.Strings(rest)
		for _, k := range rest {
			o = append(o, KV{k, passThrough(x[k])})
		}
		return o
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = passThrough(e, first...)
		}
		return out
	case int64:
		return int(x)
	}
	return v
}

// programRow is one program's line of the report: what the module file says of it and, when it is counted, its progress. A
// figure nobody has measured is null, never 0.
func (p *Project) programRow(root string, m map[string]any) (Obj, error) {
	row := Obj{}
	for _, k := range []string{"file", "kind", "confirmed", "format", "maker", "product", "description", "version", "linker", "date", "compiler"} {
		row = append(row, KV{k, passThrough(m[k])})
	}
	codeBytes := 0
	if v, ok := anyInt(m["code_bytes"]); ok {
		codeBytes = v
	}
	notices := passThrough(m["notices"])
	if notices == nil {
		notices = []any{}
	}
	library := passThrough(m["library"], "start", "end", "name", "basis")
	if library == nil {
		library = []any{}
	}
	isCounted := contains(counted, str(m["kind"]))
	row = append(row, KV{"code_bytes", codeBytes}, KV{"notices", notices}, KV{"counted", isCounted}, KV{"matched", nil},
		KV{"matched_bytes", nil}, KV{"open", nil}, KV{"own_bytes", nil}, KV{"library_bytes", nil}, KV{"thunk_bytes", nil},
		KV{"segments", nil}, KV{"own_from", nil}, KV{"library", library}, KV{"gate", nil})
	if !isCounted {
		return row, nil
	}
	var hs []headerRef
	if sources := str(m["sources"]); sources != "" {
		var err error
		if hs, err = moduleHeaders(root, sources); err != nil {
			return nil, err
		}
	}
	var done []headerRef
	open := 0
	var claims []claim
	for _, h := range hs {
		switch {
		case h.state == "MATCH" && !h.asm: // assembly is counted apart
			done = append(done, h)
		case h.state == "OPEN" && !h.asm:
			open++
		}
		claims = append(claims, claim{address: h.address, state: h.state, path: h.path, asm: h.asm})
	}
	row.Set("matched", len(done))
	row.Set("matched_bytes", sumSizes(done))
	row.Set("open", open)
	states, err := p.programStates(root, m, claims)
	if err != nil {
		return nil, err
	}
	row = append(row, KV{"states", states})
	if gate := str(m["gate"]); gate != "" {
		if st, err := os.Stat(filepath.Join(root, gate)); err == nil && !st.IsDir() {
			run, table, err := gateTable(filepath.Join(root, gate))
			if err != nil {
				return nil, err
			}
			same := map[int]bool{}
			for a, r := range table {
				if r["verdict"] == "SAME" && r["masked"] == "0" {
					same[a] = true
				}
			}
			var confirmed []headerRef
			for _, h := range done {
				if same[addressKey(h.address)] {
					confirmed = append(confirmed, h)
				}
			}
			row.Set("gate", Obj{{"run", run}, {"checked", len(table)}, {"same", len(same)}, {"confirmed", len(confirmed)},
				{"confirmed_bytes", sumSizes(confirmed)}})
		}
	}
	var ranges []libRange
	libs, _ := m["library"].([]any)
	for _, r := range libs {
		if t, ok := r.(map[string]any); ok {
			lr, err := libraryRange(t)
			if err != nil {
				return nil, err
			}
			ranges = append(ranges, lr)
		}
	}
	if tables := str(m["tables"]); tables != "" {
		code, err := p.loadTables(filepath.Join(root, tables))
		if err != nil {
			return nil, err
		}
		if code != nil {
			size := func(parts ...string) int {
				n := 0
				for _, f := range code.Functions {
					if contains(parts, f.Part) {
						n += f.Size
					}
				}
				return n
			}
			// A match of library code is not the program's own: the row counts the program part, as the headline does.
			parts := map[int]string{}
			for _, f := range code.Functions {
				parts[f.VA] = f.Part
			}
			// The row follows the headline: no library match, no match the check fails, and the gate's inline proofs.
			matched, matchedBytes := 0, 0
			headed := map[int]bool{}
			for _, h := range done {
				va := addressKey(h.address)
				headed[va] = true
				if part, known := parts[va]; known && part != "program" {
					continue
				}
				if code.HasFails && code.Fails[failKey{va, filepath.Base(h.path)}] {
					continue
				}
				matched++
				matchedBytes += sumSizes([]headerRef{h})
			}
			for _, f := range code.Functions {
				if size, ok := code.Inline[f.VA]; ok && !headed[f.VA] && f.Part == "program" && size == f.Size {
					matched++
					matchedBytes += size
				}
			}
			row.Set("matched", matched)
			row.Set("matched_bytes", matchedBytes)
			row.Set("own_bytes", size("program"))
			row.Set("library_bytes", size("runtime", "mfc"))
			row.Set("thunk_bytes", size("imports"))
			row.Set("own_from", "tables")
		}
	} else if len(ranges) > 0 { // a person named where the libraries lie: the rest of the code is the program's own
		lib := 0
		for _, r := range ranges {
			lib += r.bytes
		}
		row.Set("own_bytes", codeBytes-lib)
		row.Set("library_bytes", lib)
		row.Set("own_from", "library ranges")
	}
	if segs, ok := m["segments"].([]any); ok && len(segs) > 0 {
		var out []any
		for _, s := range segs {
			t, _ := s.(map[string]any)
			number, _ := anyInt(t["number"])
			bytes, _ := anyInt(t["bytes"])
			var mine []headerRef
			for _, h := range done {
				if seg, _, _ := strings.Cut(h.address, ":"); seg == strconv.Itoa(number) {
					mine = append(mine, h)
				}
			}
			libBytes := 0
			for _, r := range ranges {
				if r.segment == number {
					libBytes += r.bytes
				}
			}
			out = append(out, Obj{{"number", number}, {"name", str(t["name"])}, {"bytes", bytes}, {"matched", len(mine)},
				{"matched_bytes", sumSizes(mine)}, {"library_bytes", libBytes}})
		}
		row.Set("segments", out)
	}
	return row, nil
}

func (p *Project) loadTables(dir string) (*CodeMap, error) {
	return LoadTables(dir, p.LibraryStart, p.LibraryEnd)
}

func rowInt(r Obj, key string) (int, bool) {
	v, _ := r.Get(key)
	n, ok := v.(int)
	return n, ok
}

// programTotal is the total over the programs of these kinds. Complete when each has its own code separated; until then the
// figure is an upper bound that counts the others whole, and `missing` names them.
func programTotal(rs []Obj, kinds []string) Obj {
	var members []Obj
	for _, r := range rs {
		if k, _ := r.Get("kind"); contains(kinds, str(k)) {
			members = append(members, r)
		}
	}
	programs := []any{}
	missing := []any{}
	atMost, matched, matchedBytes := 0, 0, 0
	for _, r := range members {
		file, _ := r.Get("file")
		programs = append(programs, file)
		own, hasOwn := rowInt(r, "own_bytes")
		code, _ := rowInt(r, "code_bytes")
		if hasOwn {
			atMost += own
		} else {
			missing = append(missing, file)
			atMost += code
		}
		n, _ := rowInt(r, "matched")
		b, _ := rowInt(r, "matched_bytes")
		matched += n
		matchedBytes += b
	}
	pct := 0.0
	if atMost != 0 {
		pct = 100.0 * float64(matchedBytes) / float64(atMost)
	}
	var ownBytes any
	if len(missing) == 0 {
		ownBytes = atMost
	}
	return Obj{{"programs", programs}, {"matched", matched}, {"matched_bytes", matchedBytes}, {"own_bytes", ownBytes},
		{"at_most_bytes", atMost}, {"complete", len(missing) == 0}, {"missing", missing}, {"matched_pct_bytes", pct}}
}

// ProgramsReport lists every program of the game with its progress, the game's total and the total with the optional
// programs. `tablesProgram` is the program the report's main line and parts count. The rebuildable figure (the game's code and
// the libraries linked into it) is not computed yet, so it is null.
func (p *Project) ProgramsReport(m Modules, root, tablesProgram string) (any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	return programsReport(m, root, tablesProgram, func(map[string]any) (*Project, error) { return p, nil })
}

// programsReport is ProgramsReport with each program counted by the project that project gives for it.
func programsReport(m Modules, root, tablesProgram string, project func(map[string]any) (*Project, error)) (any, error) {
	var rs []Obj
	rowsOut := []any{}
	for _, mod := range m.list() {
		p, err := project(mod)
		if err != nil {
			return nil, err
		}
		row, err := p.programRow(root, mod)
		if err != nil {
			return nil, err
		}
		rs = append(rs, row)
		rowsOut = append(rowsOut, row)
	}
	return Obj{{"target", str(m["target"])}, {"tables_program", tablesProgram}, {"rows", rowsOut},
		{"game", programTotal(rs, []string{kindBinary})}, {"with_optional", programTotal(rs, append([]string{kindBinary}, optional...))},
		{"rebuildable", nil}}, nil
}
