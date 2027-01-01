package progress

// A repository whose record has [[version]] entries is reported at three levels: a report for each program of each version
// (targets/<version>/<prefix>/progress.json, the page the single program always had), one for each version, and the top
// report with the totals. The totals are taken from the programs' own summaries, so the levels cannot disagree.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/layout"
	"reddington/internal/tools/headers"
)

// targetsDir is the folder, beside the top report, that holds the reports of the versions and their programs.
const targetsDir = "targets"

// unstartedKind is the kind of a module that is the product's own program: with no folder yet, its bytes still count.
const unstartedKind = kindBinary

// compilerName is the name a reader knows a compiler profile by; an id with no profile stands for itself.
func compilerName(id string) string {
	if p, ok := family.Lookup(id); ok {
		return p.Product
	}
	return id
}

// figures are the counts of a program, a version or the whole repository.
type figures struct{ matched, functions, matchedBytes, size int }

func (f *figures) add(g figures) {
	f.matched, f.functions = f.matched+g.matched, f.functions+g.functions
	f.matchedBytes, f.size = f.matchedBytes+g.matchedBytes, f.size+g.size
}

func (f figures) obj() Obj {
	pct := 0.0
	if f.size != 0 {
		pct = 100 * float64(f.matchedBytes) / float64(f.size)
	}
	return Obj{{"matched", f.matched}, {"functions", f.functions}, {"matched_bytes", f.matchedBytes}, {"bytes", f.size},
		{"matched_pct_bytes", pct}}
}

// unstarted is a program of a version that has no folder yet.
type unstarted struct {
	file  string
	bytes int
}

// unstartedOf are the product's programs that the version's module file lists and the record has no file for.
func unstartedOf(m Modules, v layout.Version) []unstarted {
	var out []unstarted
	for _, mod := range m.list() {
		file := str(mod["file"])
		has := slices.ContainsFunc(v.Files, func(f layout.File) bool { return strings.EqualFold(path.Base(f.Exe), path.Base(file)) })
		if str(mod["kind"]) != unstartedKind || has {
			continue
		}
		size, _ := anyInt(mod["code_bytes"])
		out = append(out, unstarted{file, size})
	}
	return out
}

// unitRun is the options of the run of one program.
func unitRun(o Options, u layout.Unit) Options {
	sub := o
	at := func(rel string) string { return filepath.Join(o.Root, filepath.FromSlash(rel)) }
	sub.unit = &u
	sub.Src, sub.Ghidra, sub.Tables, sub.Queue = at(u.Src()), at(u.Ghidra()), at(u.Tables()), ""
	sub.Prefix, sub.LibraryStart, sub.LibraryEnd, sub.MainLine = u.File.Prefix, u.File.CodeEnd, u.File.LibraryEnd, u.File.MainLine
	sub.Status, sub.Check, sub.JSON, sub.Output, sub.result = "", false, false, "", nil
	return sub
}

// unitsOf are the programs that version v ships, in the order the record lists them.
func unitsOf(v layout.Version, units []layout.Unit) []layout.Unit {
	var out []layout.Unit
	for _, f := range v.Files {
		i := slices.IndexFunc(units, func(u layout.Unit) bool { return u.File.Prefix == f.Prefix && slices.Contains(u.Versions, v.Name) })
		if i >= 0 {
			out = append(out, units[i])
		}
	}
	return out
}

// statusRows are the lines STATUS.md needs in a repository of several programs: a table for each version.
func statusRows(r layout.Record, units []layout.Unit, got map[string]figures) []string {
	line := func(name string, f figures) string {
		return fmt.Sprintf("| %s | %s of %s | %s of %s |", name, commas(f.matched), commas(f.functions), commas(f.matchedBytes),
			commas(f.size))
	}
	rows := []string{"| program | matched functions | matched bytes |", "|---|---|---|"}
	for _, v := range r.Versions {
		var total figures
		for _, u := range unitsOf(v, units) {
			total.add(got[u.Dir])
			rows = append(rows, line(v.Name+" "+u.File.Prefix, got[u.Dir]))
		}
		rows = append(rows, line(v.Name+" total", total))
	}
	return rows
}

// StatusLines gives the count line and the table that STATUS.md of the repository at root needs when its record has
// several programs.
func StatusLines(root string) (string, []string, error) {
	r, _, err := layout.Load(root)
	if err != nil {
		return "", nil, err
	}
	units := r.Units()
	got := map[string]figures{}
	var all figures
	for _, u := range units {
		var sum Summary
		sub := unitRun(Options{Root: root}, u)
		sub.result = &sum
		var said, failed bytes.Buffer
		if code := Run(sub, &said, &failed); code == 2 {
			return "", nil, fmt.Errorf("%s: %s%s", u.Name(), said.String(), failed.String())
		}
		got[u.Dir] = figures{sum.Matched, sum.ProgramFunctions, sum.MatchedBytes, sum.ProgramBytes}
		all.add(got[u.Dir])
	}
	for _, v := range r.Versions {
		modules, err := LoadModules(filepath.Join(root, "targets", v.Name, "modules.toml"))
		if err != nil {
			return "", nil, err
		}
		for _, p := range unstartedOf(modules, v) {
			all.size += p.bytes
		}
	}
	pct := 0.0
	if all.size != 0 {
		pct = 100 * float64(all.matchedBytes) / float64(all.size)
	}
	count := fmt.Sprintf("Matched functions: %d, %s bytes of at most %s (%.2f percent)", all.matched, commas(all.matchedBytes),
		commas(all.size), pct)
	return count, statusRows(r, units, got), nil
}

// runVersions is Run for a repository with [[version]] entries.
func runVersions(o Options, r layout.Record, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		_, _ = fmt.Fprintln(stderr, "progress: "+err.Error())
		return 2
	}
	units := r.Units()
	status := o.Status
	if o.Check && status == "" {
		status = filepath.Join(o.Root, "STATUS.md")
	}
	modules := map[string]Modules{}
	for _, v := range r.Versions {
		m, err := LoadModules(filepath.Join(o.Root, "targets", v.Name, "modules.toml"))
		if err != nil {
			return fail(err)
		}
		modules[v.Name] = m
	}

	// One program in one version keeps the STATUS.md and the output of a repository with one program.
	single := len(units) == 1
	got := map[string]figures{}
	var all figures
	var problems []string
	for _, u := range units {
		if u.File.CodeEnd == "" {
			return fail(fmt.Errorf("%s has no code_end in the record", u.Name()))
		}
		var sum Summary
		sub := unitRun(o, u)
		sub.result = &sum
		if single {
			sub.Status, sub.Check, sub.JSON = o.Status, o.Check, o.JSON
		}
		var said bytes.Buffer
		code := Run(sub, &said, stderr)
		if single {
			_, _ = stdout.Write(said.Bytes())
			if code != 0 {
				return code
			}
		} else if code == 2 {
			_, _ = fmt.Fprintf(stderr, "progress: %s:\n%s", u.Name(), said.String())
			return 2
		}
		for _, p := range sum.Problems {
			problems = append(problems, u.Name()+": "+p)
		}
		got[u.Dir] = figures{sum.Matched, sum.ProgramFunctions, sum.MatchedBytes, sum.ProgramBytes}
		all.add(got[u.Dir])
	}
	for _, v := range r.Versions {
		for _, p := range unstartedOf(modules[v.Name], v) {
			all.size += p.bytes
		}
	}

	if !single {
		if status != "" {
			text, err := headers.ReadText(status)
			if err != nil {
				return fail(err)
			}
			total := Summary{Matched: all.matched, MatchedBytes: all.matchedBytes, ProgramBytes: all.size}
			if all.size != 0 {
				total.Percent = 100 * float64(all.matchedBytes) / float64(all.size)
			}
			problems = append(problems, CheckStatus(text, total)...)
			problems = append(problems, CheckTable(text, statusRows(r, units, got))...)
		}
		writeVersionsText(stdout, o, units, got, all, problems)
		if o.Check && all.matched == 0 {
			return 2
		}
		if len(problems) > 0 {
			return 1
		}
	}
	if o.Output == "" {
		return 0
	}
	if err := writeVersions(o, r, units, got, all, modules, stderr); err != nil {
		return fail(err)
	}
	return 0
}

func writeVersionsText(stdout io.Writer, o Options, units []layout.Unit, got map[string]figures, all figures, problems []string) {
	if o.JSON {
		rows := []any{}
		for _, u := range units {
			rows = append(rows, append(Obj{{"program", u.Name()}}, got[u.Dir].obj()...))
		}
		said := []any{}
		for _, p := range problems {
			said = append(said, p)
		}
		_, _ = fmt.Fprintln(stdout, Indented(Obj{{"programs", rows}, {"totals", all.obj()}, {"problems", said}}, 0))
		return
	}
	if o.Check {
		if len(problems) > 0 {
			_, _ = fmt.Fprintf(stdout, "FAIL: %d problem(s), listed below\n", len(problems))
		} else {
			_, _ = fmt.Fprintln(stdout, "PASS: headers and STATUS.md agree")
		}
	}
	for _, u := range units {
		f := got[u.Dir]
		_, _ = fmt.Fprintf(stdout, "%s: %d of %d functions, %d of %d bytes\n", u.Name(), f.matched, f.functions, f.matchedBytes, f.size)
	}
	_, _ = fmt.Fprintf(stdout, "total: %d of %d functions, %d of %d bytes\n", all.matched, all.functions, all.matchedBytes, all.size)
	for _, p := range problems {
		_, _ = fmt.Fprintln(stdout, p)
	}
}

// writeVersions writes the three levels of report and removes the folders of versions and programs the record dropped.
func writeVersions(o Options, r layout.Record, units []layout.Unit, got map[string]figures, all figures,
	modules map[string]Modules, stderr io.Writer) error {
	top := filepath.Dir(o.Output)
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
	o.Commit, o.Generated = commit, generated
	record, err := LoadRecord(filepath.Join(o.Root, ".reddington", "scaffold.toml"))
	if err != nil {
		return err
	}
	site := (&Project{}).Apply(record)
	head := func() Obj {
		return Obj{{"schema", schema}, {"site", site}, {"generated", generated}, {"commit", commit}}
	}
	docs, err := Documents(o.Root)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	versions := []any{}
	var every []unitResult // each program once, as the first version that ships it names it
	seen := map[string]bool{}
	for _, v := range r.Versions {
		var total figures
		rows := []any{}
		var ofVersion []unitResult
		for _, u := range unitsOf(v, units) {
			rel := path.Join(targetsDir, v.Name, u.File.Prefix, "progress.json")
			keep[path.Join(v.Name, u.File.Prefix)] = true
			sub := unitRun(o, u)
			sub.Output, sub.version = filepath.Join(top, filepath.FromSlash(rel)), v.Name
			var said bytes.Buffer
			if code := Run(sub, &said, stderr); code != 0 {
				return fmt.Errorf("the report of %s could not be written:\n%s", u.Name(), said.String())
			}
			read, err := readUnitReport(sub.Output)
			if err != nil {
				return fmt.Errorf("the report of %s could not be read back: %w", u.Name(), err)
			}
			one := unitResult{v.Name, u.File.Prefix, u.File.Title, u.File.Title, read}
			ofVersion = append(ofVersion, one)
			if !seen[u.Dir] {
				seen[u.Dir] = true
				if len(r.Versions) > 1 {
					one.label += " (" + v.Title + ")"
				}
				every = append(every, one)
			}
			f := got[u.Dir]
			total.add(f)
			rows = append(rows, append(Obj{{"prefix", u.File.Prefix}, {"title", u.File.Title},
				{"compiler", compilerName(u.File.Compiler)}, {"shared", u.Shared}, {"report", rel}}, f.obj()...))
		}
		notStarted := []any{}
		for _, p := range unstartedOf(modules[v.Name], v) {
			total.size += p.bytes
			notStarted = append(notStarted, Obj{{"file", p.file}, {"bytes", p.bytes}})
		}
		block := Obj{{"name", v.Name}, {"title", v.Title}, {"totals", total.obj()}, {"files", rows}, {"not_started", notStarted}}
		versions = append(versions, block)
		programs, err := versionPrograms(o.Root, r, v, modules[v.Name])
		if err != nil {
			return err
		}
		report := append(head(), KV{"version", block}, KV{"programs", programs}, KV{"documents", docs})
		report = append(report, aggregate(ofVersion)...)
		if err := writeJSON(filepath.Join(top, targetsDir, v.Name, "progress.json"), report); err != nil {
			return err
		}
		keep[v.Name] = true
	}
	landing := append(head(), KV{"versions", versions}, KV{"totals", all.obj()},
		KV{"shared", slices.ContainsFunc(units, func(u layout.Unit) bool { return u.Shared })}, KV{"documents", docs})
	landing = append(landing, aggregate(every)...)
	if err := removeStale(filepath.Join(top, targetsDir), keep); err != nil {
		return err
	}
	return writeJSON(o.Output, landing)
}

// versionPrograms is the list of a version's programs from its module file, each counted by the bounds of its own file of
// the record; nil when the version has no module file.
func versionPrograms(root string, r layout.Record, v layout.Version, m Modules) (any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	return programsReport(m, root, "", func(mod map[string]any) (*Project, error) {
		f := v.Files[0]
		for _, c := range v.Files {
			if strings.EqualFold(path.Base(c.Exe), path.Base(str(mod["file"]))) {
				f = c
			}
		}
		record, err := LoadRecord(filepath.Join(root, ".reddington", "scaffold.toml"))
		if err != nil {
			return nil, err
		}
		p := &Project{Prefix: f.Prefix}
		p.Apply(record)
		start, err := address(f.CodeEnd)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: code_end %q is not an address", v.Name, f.Prefix, f.CodeEnd)
		}
		p.LibraryStart, p.LibraryEnd = start, start
		if f.LibraryEnd != "" {
			if p.LibraryEnd, err = address(f.LibraryEnd); err != nil {
				return nil, fmt.Errorf("%s/%s: library_end %q is not an address", v.Name, f.Prefix, f.LibraryEnd)
			}
		}
		return p, nil
	})
}

func writeJSON(name string, data Obj) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { //nolint:gosec // G301: a folder of the project
		return err
	}
	return os.WriteFile(name, []byte(Dump(data)), 0o644) //nolint:gosec // G306: a file to publish
}

// removeStale removes the reports below dir of a version or a program that keep does not name, and the folders that are
// left empty. With --output at the repository's top dir holds the sources, so nothing else is ever removed. keep holds
// "<version>" and "<version>/<prefix>".
func removeStale(dir string, keep map[string]bool) error {
	for _, depth := range []string{"*/*", "*"} {
		found, err := filepath.Glob(filepath.Join(dir, depth, "progress.json"))
		if err != nil {
			return err
		}
		for _, report := range found {
			folder := filepath.Dir(report)
			rel, err := filepath.Rel(dir, folder)
			if err != nil {
				return errors.Join(errors.New("an old report could not be removed"), err)
			}
			if keep[filepath.ToSlash(rel)] {
				continue
			}
			// The files of function rows written beside the report go with it.
			if err := writeRowFiles(report, nil); err != nil {
				return err
			}
			if err := os.Remove(report); err != nil {
				return err
			}
			// The folder goes, and the version's with it, only when nothing is left in it.
			for ; folder != dir; folder = filepath.Dir(folder) {
				if left, err := os.ReadDir(folder); err != nil || len(left) > 0 {
					break
				}
				if err := os.Remove(folder); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
