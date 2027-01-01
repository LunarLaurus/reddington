package x86gate

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/foreign"
)

// byText is a compiler that answers by what the source says, whatever a search has made of it: the object of the first
// word of its table that the text holds, else the object of no word.
type byText struct {
	mu    sync.Mutex
	words []string
	by    map[string][]byte
	other []byte
	// seen, when set, is told each source as it is compiled.
	seen func([]byte)
}

func (b *byText) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	var out, source string
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			out = p
		}
		if strings.HasSuffix(a, ".cpp") {
			source = a
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	text, err := os.ReadFile(source)
	if err != nil {
		return nil, errors.New("test: no source among " + strings.Join(args, " "))
	}
	if b.seen != nil {
		b.seen(text)
	}
	object := b.other
	for _, w := range b.words {
		if bytes.Contains(text, []byte(w)) {
			object = b.by[w]
			break
		}
	}
	return nil, os.WriteFile(out, object, 0o600)
}

func sweepRun(t *testing.T, c *byText, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"sweep", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", "work/run", "--tries", "3"}, extra...)
	var out, errb bytes.Buffer
	got := run(args, &out, &errb, c)
	return got, out.String(), errb.String()
}

// project is every file of the tree outside the run's own folder.
func project(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "work" {
				return filepath.SkipDir
			}
			return nil
		}
		files[filepath.ToSlash(path)] = read(t, path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func sameFiles(t *testing.T, before, after map[string]string) {
	t.Helper()
	for name, text := range after {
		if before[name] != text {
			t.Errorf("%s was written: %q", name, text)
		}
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			t.Errorf("%s was removed", name)
		}
	}
}

const keptOpen = openHead + "// OPEN: tried the loop both ways\nint f() { return 7; }\n"

func TestSweepWritesNothingForADraftThatIsNotNearer(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": keptOpen, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	before := project(t)
	c := &byText{words: []string{"return 7"}, by: map[string][]byte{"return 7": objectOf(nearBytes)}, other: objectOf(farBytes)}
	got, out, errText := sweepRun(t, c, "--drafts", "cand")
	if got != 0 || !strings.Contains(out, "sweep: 0 newly match") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	sameFiles(t, before, project(t))
}

func TestSweepWritesAMatchTheGateSaid(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": keptOpen, "cand/a.cpp": openHead + "int f() { return 2; }\n"})
	c := &byText{words: []string{"return 2"}, by: map[string][]byte{"return 2": objectOf(code)}, other: objectOf(farBytes)}
	got, out, errText := sweepRun(t, c, "--drafts", "cand")
	if got != 0 || !strings.HasPrefix(read(t, "src/f.cpp"), "// 0x00401000 MATCH ") || !strings.Contains(out, "sweep: 1 newly match") {
		t.Fatalf("exit %d, stdout %q, stderr %q, kept %q", got, out, errText, read(t, "src/f.cpp"))
	}
}

// A search resolves g_00401008 from the name itself. What sweep writes has to pass without that.
func TestSweepWritesNoMatchThatRestsOnAGuessedName(t *testing.T) {
	symbols := "[[symbol]]\nname = \"_other\"\naddress = \"0x00401004\"\n"
	keepTree(t, map[string]string{"src/f.cpp": keptOpen, "symbols.toml": symbols,
		"cand/a.cpp": openHead + "int f() { return 3; }\n"})
	guessed := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code,
		Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_g_00401008", Rel: true}}}})
	c := &byText{words: []string{"return 3"}, by: map[string][]byte{"return 3": guessed}, other: objectOf(farBytes)}
	got, out, errText := sweepRun(t, c, "--drafts", "cand", "--symbols", "symbols.toml")
	if got != 0 || strings.Contains(read(t, "src/f.cpp"), " MATCH ") || read(t, "symbols.toml") != symbols {
		t.Fatalf("exit %d, stdout %q, stderr %q, kept %q", got, out, errText, read(t, "src/f.cpp"))
	}
}

func TestSweepWithoutDraftsSearchesTheKeptSourceAndCarriesItsNotes(t *testing.T) {
	kept := openHead + "// guess: the count is signed\nint f() { return 7; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept})
	c := &byText{other: objectOf(code)}
	got, out, errText := sweepRun(t, c)
	text := read(t, "src/f.cpp")
	// The source already matches, so keep leaves it: the header is a person's to change.
	if got != 0 || text != kept {
		t.Fatalf("exit %d, stdout %q, stderr %q, kept %q", got, out, errText, text)
	}
	got2 := withNotes(openHead+"int f() { return 1; }\n", kept)
	if got2 != openHead+"// guess: the count is signed\nint f() { return 1; }\n" {
		t.Fatalf("notes %q", got2)
	}
}

func TestWithNotesLeavesOutWhatTheGateWouldRead(t *testing.T) {
	old := openHead + "// OPEN: words\n// tried flags=-O2\n// DISTANCE order=1\nint f();\n"
	if got := withNotes(openHead+"int f();\n", old); got != openHead+"int f();\n" {
		t.Fatalf("notes %q", got)
	}
}

func TestSweepAndKeepRefuseAnApproximatedDraft(t *testing.T) {
	draft := openHead + foreign.ApproximatedMarker + " a switch was written as ifs\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"cand/a.cpp": draft})
	c := &byText{other: objectOf(code)}
	got, out, errText := sweepRun(t, c, "--drafts", "cand")
	if got != 0 || read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "marked approximated") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	b := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}
	_, out, _ = runCommand(t, b, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "marked approximated") {
		t.Fatalf("stdout %q", out)
	}
}

func TestSweepCountsFilesWithMoreThanOneFunction(t *testing.T) {
	two := keptOpen + "// 0x00401010 MATCH size=1\nvoid g() {}\n"
	keepTree(t, map[string]string{"src/f.cpp": two})
	before := project(t)
	got, out, errText := sweepRun(t, &byText{other: objectOf(code)})
	if got != 0 || !strings.Contains(out, "1 files hold more than one function") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	sameFiles(t, before, project(t))
}

func TestSweepKeepsAtATenthAndTakesNoLoosening(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	got, out, errText := sweepRun(t, &byText{other: objectOf(hopelessBytes)}, "--drafts", "cand")
	if got != 0 || read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "a first attempt needs a tenth") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	for _, flag := range [][]string{{"--add-symbols"}, {"--floor", "0"}, {"--keep-meaning=false"}} {
		keepTree(t, map[string]string{})
		if got, _, errText := sweepRun(t, &byText{}, flag...); got != 3 {
			t.Errorf("%v: exit %d, stderr %q", flag, got, errText)
		}
	}
}

// Address names are symbols for sweep and keep when asked, and the symbol file is not written.
func TestSweepAndKeepTakeSymbolsFromNames(t *testing.T) {
	symbols := "[[symbol]]\nname = \"_other\"\naddress = \"0x00401004\"\n"
	guessed := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code,
		Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_g_00401008", Rel: true}}}})
	tree := map[string]string{"symbols.toml": symbols, "cand/a.cpp": openHead + "int f() { return 3; }\n"}

	keepTree(t, tree)
	got, out, errText := sweepRun(t, &byText{other: guessed}, "--drafts", "cand", "--symbols", "symbols.toml",
		"--symbols-from-names")
	if got != 0 || !strings.Contains(out, "sweep: 1 newly match") || read(t, "symbols.toml") != symbols {
		t.Fatalf("sweep: exit %d, stdout %q, stderr %q", got, out, errText)
	}

	for _, asked := range []bool{false, true} {
		keepTree(t, tree)
		args := []string{"--candidate", "cand", "--symbols", "symbols.toml"}
		if asked {
			args = append(args, "--symbols-from-names")
		}
		c := &byPath{objects: map[string][]byte{"cand/a.cpp": guessed, "src/f.cpp": guessed}}
		_, out, errText := runCommand(t, c, "keep", args...)
		if strings.Contains(read(t, "src/f.cpp"), " MATCH ") != asked || read(t, "symbols.toml") != symbols {
			t.Fatalf("keep %v: stdout %q, stderr %q, kept %q", asked, out, errText, read(t, "src/f.cpp"))
		}
	}
}

// A function the meaning-keeping walk does not match is walked again with every rewrite, and nothing short of a match is
// written from that walk.
func TestSweepWalksAgainWithEveryRewriteForMatchesOnly(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": keptOpen, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	before := project(t)
	c := &byText{words: []string{"return 7"}, by: map[string][]byte{"return 7": objectOf(nearBytes)}, other: objectOf(farBytes)}
	got, out, errText := sweepRun(t, c, "--drafts", "cand")
	if _, err := os.Stat("work/run/pass1-0x00401000any"); got != 0 || err != nil {
		t.Fatalf("exit %d, %v, stdout %q, stderr %q", got, err, out, errText)
	}
	sameFiles(t, before, project(t))
}

// Under exact a nearer source stays where it is and a match is written.
func TestKeepSourcesExactWritesOnlyAMatch(t *testing.T) {
	for _, tc := range []struct {
		object  []byte
		written bool
	}{{objectOf(nearBytes), false}, {objectOf(code), true}} {
		keepTree(t, map[string]string{"src/f.cpp": keptOpen, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
		before := project(t)
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		common := addCommon(fs)
		if err := parse(fs, []string{"--target", "WIDGET.EXE", "--compiler-dir", "cc"}, common); err != nil {
			t.Fatal(err)
		}
		cfg, list, err := common.loadForSources(&bytes.Buffer{}, ".reddington/flags")
		if err != nil {
			t.Fatal(err)
		}
		c := &byText{words: []string{"return 1"}, by: map[string][]byte{"return 1": tc.object}, other: objectOf(farBytes)}
		var out bytes.Buffer
		in := keepInput{cfg: cfg, list: list, jobs: 1, floor: leastFloor, runner: c, exact: true, paths: []string{"cand/a.cpp"}}
		if _, err := keepSources(in, &out, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		if !tc.written {
			sameFiles(t, before, project(t))
		} else if !strings.Contains(read(t, "src/f.cpp"), " MATCH ") {
			t.Fatalf("stdout %q, kept %q", out.String(), read(t, "src/f.cpp"))
		}
	}
}

// What is decided for one function is written, and said, before the next is begun: a run that is stopped keeps it.
func TestSweepWritesEachFunctionAsItIsDecided(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp": openHead + "int f() { return 1; }\n",
		"cand/b.cpp": "// 0x00401004 OPEN flags=-3 size=4\nint second() { return 2; }\n",
	})
	put(t, ".reddington/functions.toml", openList+"\n[[function]]\nname = \"ww_00401004\"\nsymbol = \"f\"\nsource = \"src/g.cpp\"\naddress = \"0x00401004\"\ngap = 4\n")
	var out, errb bytes.Buffer
	checked := false
	c := &byText{other: objectOf(code)}
	c.seen = func(source []byte) {
		if !checked && bytes.Contains(source, []byte("second")) {
			checked = true
			if !strings.Contains(read(t, "src/f.cpp"), " MATCH ") || !strings.Contains(out.String(), "KEPT match src/f.cpp") {
				t.Errorf("the first function was not written before the second was compiled: %q", out.String())
			}
		}
	}
	run([]string{"sweep", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", "work/run", "--tries", "3",
		"--jobs", "1", "--drafts", "cand"}, &out, &errb, c)
	if !checked {
		t.Fatalf("the second function was never compiled: %q %q", out.String(), errb.String())
	}
}

func TestSweepNeedsAFolderInsideTheProject(t *testing.T) {
	keepTree(t, map[string]string{})
	refused := []string{"../elsewhere", "work/../../elsewhere", "/elsewhere", filepath.Join(t.TempDir(), "run")}
	if runtime.GOOS == "windows" {
		refused = append(refused, `\elsewhere`, "C:elsewhere")
	}
	for _, out := range refused {
		var o, e bytes.Buffer
		if got := run([]string{"sweep", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", out}, &o, &e, &byText{}); got != 3 {
			t.Errorf("%s: exit %d, stderr %q", out, got, e.String())
		}
	}
}

// Under --any-meaning a near miss is named and never written.
func TestListUnsureNamesANearMissAndWritesNothing(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": keptOpen, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	before := project(t)
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	common := addCommon(fs)
	if err := parse(fs, []string{"--target", "WIDGET.EXE", "--compiler-dir", "cc"}, common); err != nil {
		t.Fatal(err)
	}
	cfg, list, err := common.loadForSources(&bytes.Buffer{}, ".reddington/flags")
	if err != nil {
		t.Fatal(err)
	}
	c := &byText{words: []string{"return 1"}, by: map[string][]byte{"return 1": objectOf(nearBytes)}, other: objectOf(farBytes)}
	var out bytes.Buffer
	in := keepInput{cfg: cfg, list: list, jobs: 1, floor: leastFloor, runner: c, paths: []string{"cand/a.cpp"}}
	if err := listUnsure(in, &out, &bytes.Buffer{}); err != nil || !strings.Contains(out.String(), "cand/a.cpp: read before keeping") {
		t.Fatalf("%v, stdout %q", err, out.String())
	}
	sameFiles(t, before, project(t))
}

func TestSearchArgsLeavesOutWhatIsSweepsOwn(t *testing.T) {
	got := searchArgs([]string{"--drafts", "d", "--out=o", "--any-meaning", "--jobs", "2", "-passes", "3", "--tries", "9",
		"--seed=4", "--target", "T"})
	if strings.Join(got, " ") != "--tries 9 --target T" {
		t.Fatalf("args %q", got)
	}
}
