package progress

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/tools/scores"
)

// copyTree copies a folder of the testdata into a fresh temporary one, outside any git checkout.
func copyTree(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return to
}

func golden(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "golden", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func run(t *testing.T, o Options) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(o, &stdout, &stderr)
	return code, strings.ReplaceAll(stdout.String(), "\r\n", "\n"), stderr.String()
}

// The golden files are what the scaffold's Python tools/progress.py printed for the same project, so these tests hold the Go
// port to the script's output. One figure differs on purpose: with tables, the headline function count of the report leaves
// the import thunks and the run-time library out, as the byte count and the STATUS.md table always did.

func TestTheCheckSaysEveryProblemTheScriptSaid(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "problems"))
	code, out, errText := run(t, Options{Root: root, Check: true})
	if code != 1 || errText != "" || out != golden(t, "problems_check.txt") {
		t.Fatalf("exit %d, stderr %q\n%s", code, errText, out)
	}
}

func TestTheSummaryTextAndJSONAreTheScripts(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "problems"))
	if code, out, _ := run(t, Options{Root: root}); code != 1 || out != golden(t, "problems_text.txt") {
		t.Fatalf("text: exit %d\n%s", code, out)
	}
	if code, out, _ := run(t, Options{Root: root, JSON: true}); code != 1 || out != golden(t, "problems_json.txt") {
		t.Fatalf("json: exit %d\n%s", code, out)
	}
}

// added are the figures the script never wrote: the states of the functions, as a key of the report and of each program.
var added = regexp.MustCompile(`(?m)^"states": \{[^}]*\},\n|,"states":\{[^}]*\}`)

func TestTheReportIsTheScriptsToTheByte(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "clean"))
	out := filepath.Join(t.TempDir(), "site", "progress.json")
	code, text, errText := run(t, Options{Root: root, Output: out, Commit: "c", Generated: "t"})
	if code != 0 || errText != "" {
		t.Fatalf("exit %d, stderr %q\n%s", code, errText, text)
	}
	data, err := os.ReadFile(out) //nolint:gosec // G304: a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	if got := added.ReplaceAllString(strings.ReplaceAll(string(data), "\r\n", "\n"), ""); got != golden(t, "clean_report.json") {
		t.Fatalf("the report differs from the script's:\n%s", got)
	}
}

// A partial function carries its lanes into the report's row, and the report is still written.
func TestTheReportHoldsTheLanesOfAPartialFunction(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "clean"))
	source := []byte("// 0x00401040 OPEN flags=/O1 size=40\n")
	if err := os.WriteFile(filepath.Join(root, "src", "zz_00401040.cpp"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	row := scores.Row{Program: "ZZ.EXE", Address: "0x00401040", Distance: gate.Distance{Order: 1, Inserted: 1},
		SourceHash: scores.SourceHash(source)}
	if err := scores.Update(filepath.Join(root, "tables", "scores.csv"), nil, []scores.Row{row}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "progress.json")
	if code, text, errText := run(t, Options{Root: root, Output: out, Commit: "c", Generated: "t"}); code != 0 {
		t.Fatalf("exit %d %s\n%s", code, errText, text)
	}
	data, err := os.ReadFile(out) //nolint:gosec // G304: a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "[3,100,0,[1],[1,0,0]]") {
		t.Errorf("no lanes in the report:\n%s", data)
	}
}

// A function refused only for what the six ranked lanes do not see is partial with a total above 0, never matched.
func TestARefusalOutsideTheSixLanesIsNotAMatch(t *testing.T) {
	source := filepath.Join(t.TempDir(), "a.c")
	text := []byte("// 0x00401000 OPEN flags=/O2 size=8\n")
	if err := os.WriteFile(source, text, 0o600); err != nil {
		t.Fatal(err)
	}
	key := scores.Key("G.EXE", "0x00401000")
	book := scoreBook{rows: map[string]scores.Row{key: {Distance: gate.Distance{References: 1},
		SourceHash: scores.SourceHash(text)}}}
	all, err := book.standings("G.EXE", []claim{{"0x00401000", "OPEN", source, false}})
	if err != nil {
		t.Fatal(err)
	}
	if s := all[key]; s.matched || s.kind != kindPartial || s.score == 0 {
		t.Errorf("%+v", s)
	}
}

func TestNothingIsWrittenWhileThereAreProblems(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "problems"))
	out := filepath.Join(t.TempDir(), "progress.json")
	if code, _, _ := run(t, Options{Root: root, Output: out, Commit: "c", Generated: "t"}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a report was written")
	}
}

func TestAnotherGhidraListLeavesTheTablesOut(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "problems"))
	code, out, _ := run(t, Options{Root: root, Check: true, Ghidra: filepath.Join(root, "ghidra_functions.txt")})
	if code != 1 || strings.Contains(out, "own code:") || !strings.HasPrefix(out, "FAIL: ") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestTheUnionMainLineCountsTheLibraryFunctionsToo(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "problems"))
	_, carve, _ := run(t, Options{Root: root})
	_, union, _ := run(t, Options{Root: root, MainLine: "union"})
	if !strings.Contains(carve, "program functions: 10; library: 0") || !strings.Contains(union, "program functions: 12; library: 0") ||
		!strings.Contains(union, "bytes of 1,044,480 (") {
		t.Fatalf("carve:\n%s\nunion:\n%s", carve, union)
	}
}

func TestBadInputIsExitTwoWithAMessage(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "problems"))
	for name, o := range map[string]Options{
		"no prefix":  {Root: t.TempDir()},
		"bad mode":   {Root: root, MainLine: "other"},
		"no ghidra":  {Root: root, Ghidra: filepath.Join(root, "missing.txt")},
		"no status":  {Root: root, Status: filepath.Join(root, "missing.md")},
		"bad number": {Root: root, LibraryStart: "zz"},
	} {
		var stdout, stderr bytes.Buffer
		if code := Run(o, &stdout, &stderr); code != 2 || stderr.Len() == 0 {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr.String())
		}
	}
	// A check that found no header line at all fails, with its own exit code.
	empty := t.TempDir()
	for name, text := range map[string]string{"ghidra_functions.txt": "", "STATUS.md": "Matched functions: 0, 0 bytes of at most 0\n",
		filepath.Join(".reddington", "scaffold.toml"): "prefix = 'zz'\ncode_end = '0x500000'\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(empty, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(empty, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(empty, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if code := Run(Options{Root: empty, Check: true}, &stdout, io.Discard); code != 2 ||
		!strings.HasPrefix(stdout.String(), "FAIL: nothing to check, no header line under src/") {
		t.Fatalf("exit %d\n%s", code, stdout.String())
	}
}

// A C compiler and a C++ compiler can give different bytes, so a project may need both: a function in a .c file counts like one in
// a .cpp file, with and without the tables, and in the history.
func TestCSourcesCountLikeCppSources(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		filepath.Join(".reddington", "scaffold.toml"): "prefix = 'gm'\ncode_end = '0x500000'\n",
		"ghidra_functions.txt":                        "0x00401000\n0x00401040\n",
		"STATUS.md":                                   "Matched functions: 2, 96 bytes of at most 96\n",
		filepath.Join("src", "gm_00401000.c"):         "// 0x00401000 MATCH flags=/O1 size=64\nint fn_00401000(void) { return 1; }\n",
		filepath.Join("src", "gm_00401040.cpp"):       "// 0x00401040 MATCH flags=/O1 size=32\nint fn_00401040() { return 1; }\n",
	}
	for name, text := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, _ := run(t, Options{Root: root})
	if code != 0 || !strings.HasPrefix(out, "matched: 2 functions, 96 bytes of ") {
		t.Fatalf("without tables: exit %d\n%s", code, out)
	}
	table := "address,end,size,kind,name\n0x00401000,0x00401040,64,game,a\n0x00401040,0x00401060,32,game,b\n"
	if err := os.MkdirAll(filepath.Join(root, "tables"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tables", "functions.csv"), []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run(t, Options{Root: root})
	if code != 0 || !strings.HasPrefix(out, "matched: 2 functions, 96 bytes of ") || !strings.Contains(out, "own code: 2 functions, 96 bytes of 96 ") {
		t.Fatalf("with tables: exit %d\n%s", code, out)
	}
}

func TestTheMainLineTakesCAndCppFilesWithThePrefixInAnyCase(t *testing.T) {
	p := &Project{Prefix: "gm"}
	for name, want := range map[string]bool{"gm_00401000.c": true, "gm_00401000.cpp": true, "GM_00401060.C": true, "gm_x.CPP": true,
		"gm_00401000.h": false, "other_00401000.c": false, "xgm_1.c": false} {
		if got := p.gated(filepath.Join("src", name)); got != want {
			t.Errorf("gated(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestPythonsFloatsAndStringsInTheReport(t *testing.T) {
	floats := map[float64]string{0: "0.0", 1: "1.0", 100: "100.0", 13.590123456789: "13.590123456789", 0.1: "0.1", 1e-5: "1e-05",
		1.5e-4: "0.00015", 1e16: "1e+16", 123456789.125: "123456789.125", 17.67263264788017: "17.67263264788017", -2.5: "-2.5"}
	for f, want := range floats {
		if got := pyFloat(f); got != want {
			t.Errorf("pyFloat(%v) = %q, want %q", f, got, want)
		}
	}
	if got := quote("a\"b\\c\n\t\x01\u00e9\U0001F600", false); got != "\"a\\\"b\\\\c\\n\\t\\u0001\u00e9\U0001F600\"" {
		t.Errorf("quote = %s", got)
	}
	if got := quote("\u00e9\U0001F600\x7f", true); got != `"\u00e9\ud83d\ude00\u007f"` {
		t.Errorf("quote ascii = %s", got)
	}
}

func TestDumpPutsOneListItemOnALine(t *testing.T) {
	data := Obj{{"a", 1}, {"list", []any{Obj{{"x", 1}}, []any{2, "t"}}}, {"empty", []any{}}, {"none", nil}, {"o", Obj{{"k", 1.0}}}}
	want := "{\n\"a\": 1,\n\"list\": [\n{\"x\":1},\n[2,\"t\"]\n],\n\"empty\": [],\n\"none\": null,\n\"o\": {\"k\":1.0}\n}\n"
	if got := Dump(data); got != want {
		t.Fatalf("dump:\n%s", got)
	}
	got := Indented(Obj{{"n", 1}, {"e", Obj{}}, {"l", []any{}}, {"p", Obj{{"q", []any{1}}}}}, 0)
	if want := "{\n  \"n\": 1,\n  \"e\": {},\n  \"l\": [],\n  \"p\": {\n    \"q\": [\n      1\n    ]\n  }\n}"; got != want {
		t.Fatalf("indented:\n%s", got)
	}
}

func TestCommasGroupThousands(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1306456: "1,306,456", -12345: "-12,345"} {
		if got := commas(n); got != want {
			t.Errorf("commas(%d) = %q, want %q", n, got, want)
		}
	}
}
