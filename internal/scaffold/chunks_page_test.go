package scaffold

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/tools/progress"
)

// manyFunctionsProject has five source units of 600 functions each, so that its rows are most of its report.
func manyFunctionsProject(t *testing.T) string {
	t.Helper()
	var starts []uint32
	var functions, units strings.Builder
	functions.WriteString("address,end,size,kind,name,module,class\n")
	units.WriteString("file,code,kind,start_from\n")
	for i := range 3000 {
		addr := uint32(0x401000 + i*0x40)
		unit := fmt.Sprintf("unit%03d.cpp", i/600)
		starts = append(starts, addr)
		fmt.Fprintf(&functions, "0x%08x,0x%08x,64,program,fn_%08x,%s,\n", addr, addr+64, addr, unit)
		if i%600 == 0 {
			fmt.Fprintf(&units, "%s,0x%08x,program,sure\n", unit, addr)
		}
	}
	dir := fixtureProject(t, "msvc", "Fixture Many", "fm", 0x30000, starts)
	putFiles(t, dir, map[string]string{"tables/functions.csv": functions.String(), "tables/modules.csv": units.String(),
		"src/fm_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=64\nvoid f() {}\n"})
	return dir
}

// goReport writes the project's report with reddington's own counter, with this limit on a file (0: the publishing one).
func goReport(t *testing.T, dir string, limit int) (reportFile string, report map[string]any) {
	t.Helper()
	reportFile = filepath.Join(t.TempDir(), "progress.json")
	var out, errs strings.Builder
	if code := progress.Run(progress.Options{Root: dir, Output: reportFile, Commit: "abc", Generated: "now",
		PublishLimit: limit}, &out, &errs); code != 0 {
		t.Fatalf("progress exits %d\n%s%s", code, out.String(), errs.String())
	}
	raw, err := os.ReadFile(reportFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	return reportFile, report
}

// A report over the limit keeps its function rows in further files. The page draws the same sections from it, fetches
// the rows of a source file when the address asks for that file, all of them when a search starts, and says so when a
// file cannot be fetched.
func TestThePageReadsAReportSplitOverSeveralFiles(t *testing.T) {
	dir := manyFunctionsProject(t)
	whole, wholeReport := goReport(t, dir, 0)
	if _, split := wholeReport["function_files"]; split {
		t.Fatal("a report under the limit is split")
	}
	const limit = 60000
	reportFile, report := goReport(t, dir, limit)
	names, _ := report["function_files"].([]any)
	if len(names) < 2 {
		t.Fatalf("the report over the limit names %d files of rows", len(names))
	}
	entries, err := os.ReadDir(filepath.Dir(reportFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if info, err := e.Info(); err != nil || info.Size() > limit {
			t.Errorf("%s is over the limit of %d", e.Name(), limit)
		}
	}

	const hash, typed = "#file=unit001.cpp", "fn_0040"
	want := drawReport(t, dir, whole, hash, typed)
	got := drawReport(t, dir, reportFile, hash, typed)
	if got.FileRows != want.FileRows || got.FileRows == 0 || got.FileNote != want.FileNote {
		t.Errorf("the dialog shows %d rows, %q; from one file %d, %q", got.FileRows, got.FileNote, want.FileRows, want.FileNote)
	}
	if got.Found != want.Found || len(want.Fetched) != 0 || len(got.Fetched) != len(names) {
		t.Errorf("search found %q (from one file %q) after %v", got.Found, want.Found, got.Fetched)
	}
	for _, url := range got.Fetched {
		if !strings.HasSuffix(url, ".json?v=abc") {
			t.Errorf("fetched %q without the commit", url)
		}
	}
	for name, section := range want.Sections {
		if got.Sections[name].Data != section.Data {
			t.Errorf("section %s differs between the two shapes", name)
		}
	}
	if one := drawReport(t, dir, reportFile, hash); len(one.Fetched) != 2 || len(names) <= 2 || one.FileRows != 600 {
		// The rows of unit001.cpp run over two files.
		t.Errorf("opening one file of %d fetched %v and shows %d rows", len(names), one.Fetched, one.FileRows)
	}

	if err := os.Remove(filepath.Join(filepath.Dir(reportFile), "progress-functions-1.json")); err != nil {
		t.Fatal(err)
	}
	broken := drawReport(t, dir, reportFile, "#file=unit000.cpp", typed)
	if !strings.Contains(broken.FileNote, "Could not load the functions") || !strings.Contains(broken.Found, "could not load") {
		t.Errorf("a failed fetch says %q and %q", broken.FileNote, broken.Found)
	}
}
