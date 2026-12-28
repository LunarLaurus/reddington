package x86gate

import (
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
)

// mostSpellings is how many spellings of one function nearmiss keeps.
const mostSpellings = 3

// mostDrafts is how many first drafts of one function it adds.
const mostDrafts = 6

// draftKey is a function and a language: each language gets its own share of the drafts.
type draftKey struct {
	address uint32
	ext     string
}

// missed is a spelling that a search left near the target.
type missed struct {
	address     uint32
	size        int
	far         float64
	flags, left string
	file, text  string
}

// runNearmiss gathers the near misses of earlier searches into a list for the next one: for each function that is still
// open the nearest spellings of all the runs. It also sorts them by what is wrong, so that a rewrite which is missing
// shows as a large group. It never compiles.
func runNearmiss(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate nearmiss", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	runs := set.List(settings.X86Run)
	list := set.String(settings.X86FunctionList)
	drafts := set.String(settings.X86Drafts)
	near := set.Int(settings.X86Close)
	out := set.String(settings.X86Out)
	fail := func(err error) int { return usageError(stderr, "nearmiss: "+err.Error()) }
	if err := set.Parse(args); err != nil {
		return fail(err)
	}
	if len(*runs) == 0 || *out == "" || *near < 0 {
		return fail(fmt.Errorf("needs --run, --out and a --close of 0 or more"))
	}
	if _, err := os.Stat(*out); err == nil {
		return fail(fmt.Errorf("%s exists; each run writes a new folder", *out))
	}
	solved := map[uint32]bool{}
	if *list != "" {
		fns, err := gate.LoadFunctions(*list, "")
		if err != nil {
			return fail(err)
		}
		for _, f := range fns {
			solved[f.Address] = true
		}
	}
	at := map[uint32][]missed{}
	for _, run := range *runs {
		rows, equal, err := readRun(run)
		if err != nil {
			return fail(err)
		}
		for _, a := range equal {
			solved[a] = true
		}
		for _, m := range rows {
			if m.far <= float64(*near) {
				at[m.address] = append(at[m.address], m)
			}
		}
	}
	kept := make([][]missed, 0, len(at))
	for a, ms := range at {
		if !solved[a] {
			kept = append(kept, nearestOf(ms))
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		if a, b := kept[i][0], kept[j][0]; a.far != b.far {
			return a.far < b.far
		}
		return kept[i][0].address < kept[j][0].address
	})
	// What came near can be a dead end: it looks like the target, but what it was made of has been lost. The next search
	// therefore starts from the first drafts as well.
	first := map[uint32][]missed{}
	if *drafts != "" {
		fns, err := gate.LoadFunctions(*drafts, "")
		if err != nil {
			return fail(err)
		}
		open := map[uint32]bool{}
		for _, ms := range kept {
			open[ms[0].address] = true
		}
		count := map[draftKey]int{}
		for _, f := range fns {
			key := draftKey{f.Address, gate.SourceExt(f.Source)}
			if !open[f.Address] || count[key] >= mostDrafts {
				continue
			}
			text, err := os.ReadFile(f.Source)
			if err != nil {
				return fail(err)
			}
			count[key]++
			first[f.Address] = append(first[f.Address], missed{address: f.Address, size: f.Size, flags: f.Flags, file: f.Source, text: string(text)})
		}
	}
	if err := os.MkdirAll(filepath.Join(*out, "src"), 0o750); err != nil {
		return fail(err)
	}
	var functions, table strings.Builder
	table.WriteString("address,size,distance,left,file\n")
	faults := map[string][]string{}
	for _, ms := range kept {
		for i, m := range append(slices.Clone(ms), first[ms[0].address]...) {
			name := fmt.Sprintf("near_%08x", m.address)
			if i > 0 {
				name += fmt.Sprintf("_%d", i)
			}
			// a draft or attempt stays in its language: a .c file is compiled as C
			file := "src/" + name + gate.SourceExt(m.file)
			if err := os.WriteFile(filepath.Join(*out, filepath.FromSlash(file)), []byte(m.text), 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
			functions.WriteString(gate.FunctionRow(gate.Function{Name: name, Symbol: fmt.Sprintf("fn_%08x", m.address),
				Source: file, Address: m.address, Size: m.size, Flags: m.flags}, gate.RowSymbol|gate.RowFlags))
		}
		m := ms[0]
		fmt.Fprintf(&table, "0x%08x,%d,%.1f,%s,%s\n", m.address, m.size, m.far, csvField(m.left), csvField(m.file))
		if m.left != "" {
			fault := faultOf(m.left)
			faults[fault] = append(faults[fault], fmt.Sprintf("0x%08x", m.address))
		}
	}
	for name, text := range map[string]string{"functions.toml": functions.String(), "nearmiss.csv": table.String()} {
		if err := os.WriteFile(filepath.Join(*out, name), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a list
			return fail(err)
		}
	}
	if err := os.WriteFile(filepath.Join(*out, "faults.csv"), []byte(faultTable(faults)), 0o644); err != nil { //nolint:gosec // G306: a report
		return fail(err)
	}
	words := faultOrder(faults)
	for _, w := range words[:min(len(words), 20)] {
		if len(faults[w]) > 1 {
			_, _ = fmt.Fprintf(stdout, "%5d  %s\n", len(faults[w]), w)
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d near misses of functions that are still open, from %d runs\n", len(kept), len(*runs))
	return 0
}

// nearestOf is the nearest few of the spellings, each text once.
func nearestOf(ms []missed) []missed {
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].far < ms[j].far })
	seen := map[string]bool{}
	var out []missed
	for _, m := range ms {
		key := gate.SourceExt(m.file) + m.text
		if !seen[key] && len(out) < mostSpellings {
			seen[key] = true
			out = append(out, m)
		}
	}
	return out
}

// readRun reads what a search wrote: the spellings it left, and the functions it solved. Columns are found by their
// names, so the report of an older version is read too.
func readRun(dir string) (rows []missed, equal []uint32, err error) {
	path := filepath.Join(dir, "search.csv")
	f, err := os.Open(path) //nolint:gosec // G304: a folder the caller names
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	all, err := r.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(all) == 0 {
		return nil, nil, fmt.Errorf("%s is empty", path)
	}
	column := map[string]int{}
	for i, n := range all[0] {
		column[n] = i
	}
	for _, n := range []string{"address", "size", "verdict", "best", "flags", "file"} {
		if _, ok := column[n]; !ok {
			return nil, nil, fmt.Errorf("%s has no column %s; is it the report of a search?", path, n)
		}
	}
	for i, row := range all[1:] {
		get := func(n string) string {
			if c, ok := column[n]; ok && c < len(row) {
				return row[c]
			}
			return ""
		}
		a, err := strconv.ParseUint(get("address"), 0, 32)
		if err != nil {
			return nil, nil, fmt.Errorf("%s, line %d: %w", path, i+2, err)
		}
		switch get("verdict") {
		case "SAME", "SAME-MOVED":
			equal = append(equal, uint32(a))
			continue
		}
		if get("file") == "" {
			continue
		}
		size, err := strconv.Atoi(get("size"))
		if err != nil {
			return nil, nil, fmt.Errorf("%s, line %d: %w", path, i+2, err)
		}
		far, err := strconv.ParseFloat(get("best"), 64)
		if err != nil {
			return nil, nil, fmt.Errorf("%s, line %d: %w", path, i+2, err)
		}
		file := filepath.Join(dir, filepath.FromSlash(get("file")))
		text, err := os.ReadFile(file) //nolint:gosec // G304: a file the search wrote
		if err != nil {
			return nil, nil, err
		}
		rows = append(rows, missed{uint32(a), size, far, get("flags"), get("left"), file, string(text)})
	}
	return rows, equal, nil
}
