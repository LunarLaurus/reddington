package progress

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"reddington/internal/layout"
	"reddington/internal/tools/headers"
	"reddington/internal/tools/scores"
)

// Options say what to count and what to write. Empty fields take the project's defaults.
type Options struct {
	// Root is the top of the project: the folder with src, tables, STATUS.md and .reddington.
	Root string
	// Src is the folder of the sources (default: src below Root).
	Src string
	// Prefix is the file prefix; default: prefix in .reddington/scaffold.toml.
	Prefix string
	// Ghidra is the function start list (default: ghidra_functions.txt below Root).
	Ghidra string
	// LibraryStart and LibraryEnd are addresses in hex; defaults: code_end and library_end of the record.
	LibraryStart, LibraryEnd string
	// MainLine is carve or union; default: main_line of the record, else carve.
	MainLine string
	// Tables is the folder of the tables (default: tables below Root, none when Ghidra is given).
	Tables string
	// Queue is the work queue (default: queue.csv in the tables folder).
	Queue string
	// Check prints the verdict first and reads STATUS.md below Root unless Status says another.
	Check bool
	// Status is the STATUS.md to check against the computed numbers.
	Status string
	// JSON prints the summary as JSON.
	JSON bool
	// Output is where the public report is written; nothing is written when there are problems.
	Output string
	// Commit and Generated are the report's commit id and time stamp (default: git HEAD, now in UTC).
	Commit, Generated string
	// PublishLimit is the largest file of the report (default: what the project's publishing step takes).
	PublishLimit int
	// unit is set for the run of one program of a repository with versions: the report speaks of it alone, for version.
	unit    *layout.Unit
	version string
	// result, when set, takes the summary of the run.
	result *Summary
}

// address reads an address written in hex, with or without 0x.
func address(text string) (int, error) {
	v, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X"), 16, 64)
	return int(v), err
}

// Run counts, checks and reports. The exit is 0 when every file is sound and, with a STATUS.md to check, the numbers agree; 1
// otherwise; 2 when --check found no function to check or an input could not be read.
func Run(o Options, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		_, _ = fmt.Fprintln(stderr, "progress: "+err.Error())
		return 2
	}
	top := o.Root
	if o.unit == nil && o.Src == "" && o.Ghidra == "" && o.Tables == "" {
		versions, _, err := layout.Load(top)
		if err != nil {
			return fail(err)
		}
		if len(versions.Versions) > 0 {
			return runVersions(o, versions, stdout, stderr)
		}
	}
	record, err := LoadRecord(filepath.Join(top, ".reddington", "scaffold.toml"))
	if err != nil {
		return fail(err)
	}
	project := &Project{Prefix: o.Prefix}
	if project.Prefix == "" {
		project.Prefix, _ = record["prefix"].(string)
	}
	if project.Prefix == "" {
		return fail(errors.New("no --prefix, and no prefix in .reddington/scaffold.toml"))
	}
	hexOf := func(flagValue, recorded string) (int, bool, error) {
		text := flagValue
		if text == "" {
			text, _ = record[recorded].(string)
		}
		if text == "" {
			return 0, false, nil
		}
		v, err := address(text)
		return v, true, err
	}
	start, ok, err := hexOf(o.LibraryStart, "code_end")
	if err != nil {
		return fail(err)
	}
	if !ok {
		return fail(errors.New("no --library-start, and no code_end in .reddington/scaffold.toml"))
	}
	project.LibraryStart, project.LibraryEnd = start, start
	if end, ok, err := hexOf(o.LibraryEnd, "library_end"); err != nil {
		return fail(err)
	} else if ok {
		project.LibraryEnd = end
	}
	mode := o.MainLine
	if mode == "" {
		mode, _ = record["main_line"].(string)
	}
	switch mode {
	case "", "carve":
	case "union":
		project.UnionMainLine = true
	default:
		return fail(fmt.Errorf("--main-line is carve or union, not %q", mode))
	}
	site := project.Apply(record)
	modulesPath := filepath.Join(top, ".reddington", "modules.toml")
	if u := o.unit; u != nil { // the record's top values describe no program: the score table is read by this exe
		for _, kv := range []KV{{"prefix", u.File.Prefix}, {"exe", u.File.Exe}, {"compiler", u.File.Compiler}, {"flags", u.File.Flags}} {
			site.Set(kv.Key, kv.Value)
		}
		modulesPath, project.srcPath = filepath.Join(top, filepath.FromSlash(u.Modules())), u.Src()
	}

	src := o.Src
	if src == "" {
		src = filepath.Join(top, "src")
	}
	everything, err := headers.Scan(src)
	if err != nil {
		return fail(err)
	}
	tables := o.Tables
	if tables == "" {
		if o.Ghidra != "" { // another list of functions belongs to another exe, so this one's tables do not apply
			tables = filepath.Join(src, "no-tables")
		} else {
			tables = filepath.Join(top, "tables")
		}
	}
	ghidraPath := o.Ghidra
	if ghidraPath == "" {
		ghidraPath = filepath.Join(top, "ghidra_functions.txt")
	}
	ghidra, err := LoadGhidra(ghidraPath)
	if err != nil {
		return fail(err)
	}
	code, err := LoadTables(tables, project.LibraryStart, project.LibraryEnd)
	if err != nil {
		return fail(err)
	}
	modules, err := LoadModules(modulesPath)
	if err != nil {
		return fail(err)
	}
	counted := modules.TableModule(tables, top)
	if sources, _ := counted["sources"].(string); sources != "" { // the tables are one program's: count only its sources against them
		files, err := headers.Glob(top, sources)
		if err != nil {
			return fail(err)
		}
		mine := map[string]bool{}
		for _, f := range files {
			abs, _ := filepath.Abs(f)
			mine[abs] = true
		}
		var kept []headers.Entry
		for _, e := range everything {
			if abs, _ := filepath.Abs(e.Path); mine[abs] {
				kept = append(kept, e)
			}
		}
		everything = kept
	}
	entries, summary := project.MainLine(everything, ghidra, code)
	if o.result != nil {
		defer func() { *o.result = summary }()
	}
	problems := append([]string(nil), summary.Problems...)
	var own *Summary
	var notes, tableRows []string
	if code != nil {
		_, ownSummary, n := project.OwnCode(everything, ghidra, code)
		own, notes = &ownSummary, n
		seen := map[string]bool{}
		problems = nil
		for _, p := range append(append([]string(nil), ownSummary.Problems...), summary.Problems...) {
			if !seen[p] {
				seen[p] = true
				problems = append(problems, p)
			}
		}
		tableRows = project.TableRows(summary, entries, ownSummary, code)
	}
	status := o.Status
	if o.Check && status == "" {
		status = filepath.Join(top, "STATUS.md")
	}
	if status != "" {
		text, err := headers.ReadText(status)
		if err != nil {
			return fail(err)
		}
		problems = append(problems, CheckStatus(text, summary)...)
		problems = append(problems, CheckTable(text, tableRows)...)
	}
	if o.Output != "" && len(problems) == 0 {
		if err := project.writeReport(o, stderr, src, everything, entries, ghidra, code, modules, counted, site, tables); err != nil {
			return fail(err)
		}
	}
	if o.JSON {
		_, _ = fmt.Fprintln(stdout, Indented(SummaryJSON(summary, problems, own), 0))
	} else {
		if o.Check {
			switch {
			case summary.Matched+summary.Open == 0:
				_, _ = fmt.Fprintln(stdout, "FAIL: nothing to check, no header line under src/")
			case len(problems) > 0:
				_, _ = fmt.Fprintf(stdout, "FAIL: %d problem(s), listed below\n", len(problems))
			default:
				_, _ = fmt.Fprintln(stdout, "PASS: headers and STATUS.md agree")
			}
		}
		_, _ = fmt.Fprint(stdout, Text(summary, own, tableRows, notes, problems))
	}
	summary.Problems = problems
	if o.Check && summary.Matched+summary.Open == 0 {
		return 2
	}
	if len(problems) > 0 {
		return 1
	}
	return 0
}

// stateReport adds the states of the main line's program to the report.
func (p *Project) stateReport(data Obj, o Options, src, tables, program string, everything, entries []headers.Entry, ghidra []int,
	code *CodeMap, counted map[string]any, site Obj) (Obj, error) {
	if program == "" {
		exe, _ := site.Get("exe")
		program = str(exe)
		if program == "" { // a project with no record and no module file: the score table says which program it is
			book, err := loadScoreBook(tables)
			if err != nil {
				return nil, err
			}
			program = book.onlyProgram()
		}
		program = filepath.Base(program)
	}
	if code != nil {
		entries, _, _ = p.OwnCode(everything, ghidra, code)
	}
	asm, err := headers.ScanAsm(src)
	if err != nil {
		return nil, err
	}
	if sources := str(counted["sources"]); sources != "" { // the assembly beside the sources of the tables' program
		files, err := headers.Glob(o.Root, asmPattern(sources))
		if err != nil {
			return nil, err
		}
		mine := map[string]bool{}
		for _, f := range files {
			mine[filepath.Clean(f)] = true
		}
		var kept []headers.Entry
		for _, e := range asm {
			if mine[filepath.Clean(e.Path)] {
				kept = append(kept, e)
			}
		}
		asm = kept
	}
	var claims []claim
	for _, group := range []struct {
		entries []headers.Entry
		asm     bool
	}{{entries, false}, {asm, true}} {
		for _, e := range group.entries {
			if h := e.Header; h != nil {
				claims = append(claims, claim{address: "0x" + hex8(int(h.VA)), state: h.State, path: e.Path, asm: group.asm})
			}
		}
	}
	book, err := loadScoreBook(tables)
	if err != nil {
		return nil, err
	}
	all, err := book.standings(program, claims)
	if err != nil {
		return nil, err
	}
	var starts []string
	var own map[string]bool // nil: every claim is the program's own
	if code != nil {
		own = map[string]bool{}
		for _, c := range claims {
			own[scores.Key(program, c.address)] = true
		}
		for _, f := range code.Functions {
			key := scores.Key(program, "0x"+hex8(f.VA))
			if f.Part == "program" {
				starts, own[key] = append(starts, key), true
			} else {
				delete(own, key) // a library function is counted with its library
			}
		}
	} else {
		for _, a := range ghidra {
			if a < p.LibraryStart {
				starts = append(starts, scores.Key(program, "0x"+hex8(a)))
			}
		}
	}
	return p.addStates(data, all, program, starts, own), nil
}

func (p *Project) writeReport(o Options, stderr io.Writer, src string, everything, entries []headers.Entry, ghidra []int, code *CodeMap, modules Modules,
	counted map[string]any, site Obj, tables string) error {
	commit := o.Commit
	if commit == "" {
		if out, err := exec.Command("git", "-C", o.Root, "rev-parse", "--short", "HEAD").Output(); err == nil { //nolint:gosec // G204: fixed arguments
			commit = strings.TrimSpace(string(out))
		}
	}
	generated := o.Generated
	if generated == "" {
		generated = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	queuePath := o.Queue
	if queuePath == "" {
		queuePath = filepath.Join(tables, "queue.csv")
	}
	queue, err := LoadQueue(queuePath)
	if err != nil {
		return err
	}
	data := p.Report(everything, ghidra, commit, generated, code, queue, site)
	tablesProgram, _ := counted["file"].(string)
	if data, err = p.stateReport(data, o, src, tables, tablesProgram, everything, entries, ghidra, code, counted, site); err != nil {
		return err
	}
	sizes := map[int]int{}
	for _, e := range entries {
		if e.Header != nil && e.Header.HasSize && e.Header.Size != 0 {
			sizes[int(e.Header.VA)] = e.Header.Size
		}
	}
	if u := o.unit; u != nil {
		folders := []string{u.Src()}
		if u.File.OldSrc != "" { // where the sources lay before the program had a folder of its own
			folders = append(folders, u.File.OldSrc)
		}
		data = append(data, KV{"history", p.history(o.Root, folders, sizes)})
	} else {
		absSrc, _ := filepath.Abs(src)
		data = append(data, KV{"history", p.History(filepath.Dir(absSrc), sizes)})
	}
	docs, err := Documents(o.Root)
	if err != nil {
		return err
	}
	data = append(data, KV{"documents", docs})
	programs, err := p.ProgramsReport(modules, o.Root, tablesProgram)
	if err != nil {
		return err
	}
	if u := o.unit; u != nil { // the programs list is the version's page, not one program's
		data = append(data, KV{"target", Obj{{"version", o.version}, {"prefix", u.File.Prefix}, {"title", u.File.Title},
			{"compiler", compilerName(u.File.Compiler)}}})
		programs = nil
	}
	data = append(data, KV{"programs", programs})
	if err := os.MkdirAll(filepath.Dir(o.Output), 0o755); err != nil { //nolint:gosec // G301: a folder of the project
		return err
	}
	limit := o.PublishLimit
	if limit == 0 {
		limit = publishLimit
	}
	text := Dump(data)
	var rowFiles map[string]string
	if len(text) > limit {
		dropEmptyTails(data)
		if text = Dump(data); len(text) > limit {
			data, rowFiles = splitRows(data, reportStem(o.Output), limit/4)
			if text = Dump(data); len(text) > limit {
				_, _ = fmt.Fprintf(stderr, "progress: %s is %d bytes, over the %d that publishing takes\n", o.Output, len(text),
					limit)
			}
		}
	}
	if err := writeRowFiles(o.Output, rowFiles); err != nil {
		return err
	}
	return os.WriteFile(o.Output, []byte(text), 0o644) //nolint:gosec // G306: a file to publish
}
