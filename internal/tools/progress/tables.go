// Package progress counts matched functions and bytes from the `// 0xVA STATE` header lines of a decompilation project's
// sources, checks STATUS.md against the counts and writes the public progress report. No exe or compiler is needed: the
// header says what is matched, the gate or the project's check proves it. It is the Go form of the scaffold's
// tools/progress.py and gives the same figures, the same STATUS.md lines and the same report.
package progress

import (
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/tools/headers"
)

// Function is one function of the exe, from tables/functions.csv.
type Function struct {
	VA, Size int
	// Part is program, mfc, runtime or imports.
	Part   string
	Name   string
	Owner  string
	Module string
	// Made is true for an inline function or one the compiler writes: it comes with its file.
	Made bool
	// Caught is true for a catch block, which is matched as part of the function before it.
	Caught bool
}

// reaches reports whether the bytes a header declares, its size and what it says lies behind, hold the whole of the catch
// block c, so that a match of that header compared the block too.
func reaches(h *headers.Header, c Function) bool {
	return h.HasSize && c.VA > int(h.VA) && c.VA+c.Size <= int(h.VA)+h.Size+h.Behind
}

// spans reports whether a header's size is its function's with a catch block that follows it: the size a project declares
// when it joined the two rows by hand.
func spans(h *headers.Header, caught []Function, size int) bool {
	for _, c := range caught {
		if c.VA >= int(h.VA)+size && c.VA+c.Size == int(h.VA)+h.Size {
			return true
		}
	}
	return false
}

// Module is one source file of the original, from tables/modules.csv.
type Module struct {
	Name  string
	Start int
	Sure  bool
}

type failKey struct {
	va   int
	name string
}

// CodeMap is the tables, read.
type CodeMap struct {
	Functions []Function
	Modules   map[string]Module
	// Fails holds (address, file name) of the MATCH lines that the project's check does not pass; HasFails is false when
	// there is no list of them.
	Fails    map[failKey]bool
	HasFails bool
	// Candidates are the starts of tables/candidates.csv, which only weaker evidence found: a header on one is not a
	// problem.
	Candidates map[int]bool
	// Inline maps the address of an inline function the gate proves, none masked, to its size; nil when there is none.
	Inline map[int]int
}

// Row is one row of a CSV table: lower-case column names, stripped values.
type Row map[string]string

// rows reads a CSV table, or nothing when the file is not there. Lines that start with # are comments.
func rows(path string) ([]Row, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a table of the project
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var kept []string
	for _, line := range strings.SplitAfter(string(text), "\n") {
		if !strings.HasPrefix(line, "#") {
			kept = append(kept, line)
		}
	}
	r := csv.NewReader(strings.NewReader(strings.Join(kept, "")))
	r.FieldsPerRecord = -1
	all, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, nil
	}
	head := make([]string, len(all[0]))
	for i, h := range all[0] {
		head[i] = strings.ToLower(strings.TrimSpace(h))
	}
	var out []Row
	for _, rec := range all[1:] {
		if len(rec) == 1 && rec[0] == "" {
			continue // a blank line, which DictReader skips
		}
		row := Row{}
		for i, h := range head {
			if i < len(rec) {
				row[h] = strings.TrimSpace(rec[i])
			} else {
				row[h] = ""
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// pick is the first of these columns that holds something.
func pick(row Row, names ...string) string {
	for _, n := range names {
		if row[n] != "" {
			return row[n]
		}
	}
	return ""
}

// parseInt reads a number as Python's int(text, base) does for base 16 or 0.
func parseInt(text string, base int) (int, error) {
	text = strings.ReplaceAll(strings.TrimSpace(text), "_", "")
	if base == 16 {
		text = strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X")
	}
	n, err := strconv.ParseInt(text, base, 64)
	return int(n), err
}

// partOfKind says which part of the exe a `kind` belongs to; empty for compiler-made code, which belongs to its module.
func partOfKind(kind string) string {
	kind = strings.ToLower(kind)
	for _, p := range []struct {
		part  string
		words []string
	}{{"mfc", []string{"mfc"}}, {"runtime", []string{"rtl", "runtime", "run-time", "library"}},
		{"imports", []string{"import"}}, {"program", []string{"game", "program", "catch block"}}} {
		for _, w := range p.words {
			if strings.Contains(kind, w) {
				return p.part
			}
		}
	}
	if kind == "thunk" {
		return "imports"
	}
	return ""
}

var doubtful = regexp.MustCompile(`(?i)probable|guess|weak`)

// LoadTables reads functions.csv, modules.csv, mfc_functions.csv, check_fail.csv and inline.csv. It returns nil when there is
// no functions.csv. This is the only place that knows the column names of the tables.
func LoadTables(tables string, libraryStart, libraryEnd int) (*CodeMap, error) {
	frows, err := rows(filepath.Join(tables, "functions.csv"))
	if err != nil || len(frows) == 0 {
		return nil, err
	}
	mfcRows, err := rows(filepath.Join(tables, "mfc_functions.csv"))
	if err != nil {
		return nil, err
	}
	mfc := map[int]Row{}
	for _, r := range mfcRows {
		if r["address"] != "" {
			va, err := parseInt(r["address"], 16)
			if err != nil {
				return nil, err
			}
			mfc[va] = r
		}
	}
	modules := map[string]Module{}
	modulePart := map[string]string{}
	modRows, err := rows(filepath.Join(tables, "modules.csv"))
	if err != nil {
		return nil, err
	}
	for _, r := range modRows {
		name, start := pick(r, "file", "name", "module"), pick(r, "code", "code_start", "start")
		if name != "" && start != "" {
			limits, ok := r["start_from"]
			if !ok {
				limits = strings.Join(rowValues(r, modRows), " ")
			}
			v, err := parseInt(start, 16)
			if err != nil {
				return nil, err
			}
			modules[name] = Module{name, v, !doubtful.MatchString(limits)}
			modulePart[name] = partOfKind(pick(r, "kind", "part"))
		}
	}
	var functions []Function
	for _, r := range frows {
		va, err := parseInt(pick(r, "address", "start"), 16)
		if err != nil {
			return nil, err
		}
		var size int
		if r["size"] != "" {
			size, err = parseInt(r["size"], 0)
		} else {
			var end int
			end, err = parseInt(r["end"], 16)
			size = end - va
		}
		if err != nil {
			return nil, err
		}
		module := pick(r, "module", "file")
		part := partOfKind(pick(r, "kind", "part"))
		if _, ok := mfc[va]; ok && (part == "" || part == "program") {
			part = "mfc"
		}
		if part == "" {
			part = modulePart[module]
		}
		if part == "" {
			switch {
			case va > libraryEnd:
				part = "imports"
			case va >= libraryStart:
				part = "runtime"
			default:
				part = "program"
			}
		}
		name := pick(r, "name", "proposed_name")
		if name == "" {
			name = "fn_" + hex8(va)
		}
		if m, ok := mfc[va]; ok {
			if m["name"] != "" {
				name = m["name"]
			}
			if module == "" {
				module = m["file"]
			}
		}
		made := strings.HasPrefix(r["detail"], "static ") || strings.Contains(r["detail"], "made by the compiler")
		functions = append(functions, Function{VA: va, Size: size, Part: part, Name: name,
			Owner: pick(r, "class", "owner", "owner_class"), Module: module, Made: made, Caught: r["kind"] == "catch block"})
	}
	sort.SliceStable(functions, func(i, j int) bool { return lessFunction(functions[i], functions[j]) })
	code := &CodeMap{Functions: functions, Modules: modules}
	if _, err := os.Stat(filepath.Join(tables, "check_fail.csv")); err == nil {
		failRows, err := rows(filepath.Join(tables, "check_fail.csv"))
		if err != nil {
			return nil, err
		}
		code.HasFails, code.Fails = true, map[failKey]bool{}
		for _, r := range failRows {
			if r["address"] != "" {
				va, err := parseInt(r["address"], 16)
				if err != nil {
					return nil, err
				}
				code.Fails[failKey{va, filepath.Base(r["file"])}] = true
			}
		}
	}
	candidates, err := rows(filepath.Join(tables, "candidates.csv"))
	if err != nil {
		return nil, err
	}
	for _, r := range candidates {
		if a := pick(r, "address", "start"); a != "" {
			va, err := parseInt(a, 16)
			if err != nil {
				return nil, err
			}
			if code.Candidates == nil {
				code.Candidates = map[int]bool{}
			}
			code.Candidates[va] = true
		}
	}
	inlineRows, err := rows(filepath.Join(tables, "inline.csv"))
	if err != nil {
		return nil, err
	}
	for _, r := range inlineRows {
		if r["address"] != "" && r["size"] != "" && r["masked"] == "0" {
			va, err := parseInt(r["address"], 16)
			if err != nil {
				return nil, err
			}
			size, err := parseInt(r["size"], 10)
			if err != nil {
				return nil, err
			}
			if code.Inline == nil {
				code.Inline = map[int]int{}
			}
			code.Inline[va] = size
		}
	}
	return code, nil
}

// rowValues are the values of a row in column order, which a map does not keep; it is only used for the doubt text, where the
// order does not matter, so the values are sorted.
func rowValues(r Row, _ []Row) []string {
	var out []string
	for _, v := range r {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func lessFunction(a, b Function) bool {
	switch {
	case a.VA != b.VA:
		return a.VA < b.VA
	case a.Size != b.Size:
		return a.Size < b.Size
	case a.Part != b.Part:
		return a.Part < b.Part
	case a.Name != b.Name:
		return a.Name < b.Name
	case a.Owner != b.Owner:
		return a.Owner < b.Owner
	case a.Module != b.Module:
		return a.Module < b.Module
	}
	return !a.Made && b.Made
}

func hex8(v int) string {
	s := strconv.FormatInt(int64(v), 16)
	for len(s) < 8 {
		s = "0" + s
	}
	return s
}

// LoadGhidra loads the sorted function start addresses from ghidra_functions.txt.
func LoadGhidra(path string) ([]int, error) {
	text, err := headers.ReadText(path)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, line := range headers.Lines(text) {
		if strings.HasPrefix(line, "0x") {
			v, err := parseInt(line, 16)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out, nil
}

// LoadQueue reads the addresses of the work queue that tools/next.py keeps, in its order; empty when there is none.
func LoadQueue(path string) ([]int, error) {
	rs, err := rows(path)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, r := range rs {
		if a := pick(r, "address", "function", "va"); a != "" {
			v, err := parseInt(a, 16)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
	}
	return out, nil
}
