package scaffold

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/survey"
)

// twoPrograms is options for a repository of two game programs, the target GAME.EXE and EXPANSION.EXE, which loads at
// the same address as the target does.
func twoPrograms(t *testing.T) Options {
	t.Helper()
	o := options(t, "msvc-6.0-8168")
	second, err := ReadTarget(writePE(t, t.TempDir(), 0x401e), "cd34")
	if err != nil {
		t.Fatal(err)
	}
	second.Name = "EXPANSION.EXE"
	o.Programs = []Program{{Title: "The Expansion", Prefix: "ex", Profile: o.Profile, Target: second,
		Ghidra: []uint32{0x401000, 0x401040}}}
	return o
}

func TestASecondProgramGetsItsOwnFolderAndModuleEntry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "programs/ex/ghidra_functions.txt"); !strings.HasSuffix(got, "0x00401000\n0x00401040\n") ||
		!strings.Contains(got, "EXPANSION.EXE") {
		t.Errorf("the second program's Ghidra list is wrong:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "programs", "ex", "src", ".gitkeep")); err != nil {
		t.Error("the second program's source folder was not written")
	}
	f, err := survey.Unmarshal([]byte(read(t, dir, ".reddington/modules.toml")))
	if err != nil {
		t.Fatal(err)
	}
	if f.Target != "GAME.EXE" || len(f.Modules) != 2 {
		t.Fatalf("modules.toml: %+v", f)
	}
	game, ex := f.Modules[0], f.Modules[1]
	if game.File != "GAME.EXE" || game.Kind != "game" || !game.Confirmed || game.Tables != "tables" ||
		game.Sources != "src/**/*.cpp" || game.Compiler != "msvc-6.0-8168" || game.CodeBytes != 0x9000 {
		t.Errorf("the target's entry: %+v", game)
	}
	if ex.File != "EXPANSION.EXE" || ex.Kind != "game" || !ex.Confirmed || ex.Tables != "programs/ex/tables" ||
		ex.Sources != "programs/ex/src/**/*.cpp" || ex.Description != "The Expansion" || ex.CodeBytes != 0x5000 {
		t.Errorf("the second program's entry: %+v", ex)
	}
	var r record
	if err := toml.Unmarshal([]byte(read(t, dir, RecordFile)), &r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.SHA256, ",") != "ab12,cd34" {
		t.Errorf("the record lists %v; want both programs' hashes, the target's first, for tools/public_check.py", r.SHA256)
	}
	if len(r.Programs) != 1 || r.Programs[0].Exe != "EXPANSION.EXE" || r.Programs[0].Prefix != "ex" ||
		r.Programs[0].Flags != "/O2" || r.Programs[0].CodeEnd != "0x406000" {
		t.Errorf("the record's program: %+v", r.Programs)
	}
}

func TestAOneProgramProjectIsWrittenAsBefore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	res, err := Write(dir, options(t, "msvc-6.0-8168"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range res.Files {
		if name == ".reddington/modules.toml" || strings.HasPrefix(name, "programs/") {
			t.Errorf("a project of one program got %s", name)
		}
	}
	if s := read(t, dir, RecordFile); strings.Contains(s, "[[program]]") {
		t.Errorf("a project of one program records programs:\n%s", s)
	}
}

func TestARecordWithProgramsRefreshesCleanly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	changed, err := Refresh(dir, true)
	if err != nil || len(changed) != 0 {
		t.Fatalf("refresh --check of a fresh two-program project: %v %v", changed, err)
	}
}

// TestARefreshKeepsTheProgramsFiles rewrites a changed owned file of a two-program project: the record still lists both
// hashes and the program, and the module file and the program's folder are left as they were.
func TestARefreshKeepsTheProgramsFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	recordBefore := read(t, dir, RecordFile)
	modulesBefore := read(t, dir, ".reddington/modules.toml")
	listBefore := read(t, dir, "programs/ex/ghidra_functions.txt")
	owned := filepath.Join(dir, filepath.FromSlash(Owned[0]))
	if err := os.WriteFile(owned, []byte("changed by hand\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := Refresh(dir, false)
	if err != nil || len(changed) != 1 || changed[0] != Owned[0] {
		t.Fatalf("refresh: %v %v; want only %s", changed, err, Owned[0])
	}
	if read(t, dir, RecordFile) != recordBefore || read(t, dir, ".reddington/modules.toml") != modulesBefore ||
		read(t, dir, "programs/ex/ghidra_functions.txt") != listBefore {
		t.Error("a refresh changed the record, the module file or the program's Ghidra list")
	}
	if _, err := os.Stat(filepath.Join(dir, "programs", "ex", "src", ".gitkeep")); err != nil {
		t.Error("a refresh removed the program's source folder")
	}
}

// TestARefreshRewritesAProgramsProgressScript changes programs/ex/tools/progress.py: --check names it, a refresh
// writes it back as the scaffold did, and a record whose program prefix would leave programs/ is refused.
func TestARefreshRewritesAProgramsProgressScript(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	name := "programs/ex/tools/progress.py"
	written := read(t, dir, name)
	if !strings.Contains(written, `ex_([0-9a-fA-F]{8})\.cpp$`) || !strings.Contains(written, "LIBRARY_START = 0x406000") {
		t.Fatal("the program's progress.py does not carry its prefix and code end")
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if changed, err := Refresh(dir, true); err != nil || len(changed) != 1 || changed[0] != name {
		t.Fatalf("refresh --check: %v %v; want only %s", changed, err, name)
	}
	if _, err := Refresh(dir, false); err != nil || read(t, dir, name) != written {
		t.Fatalf("a refresh did not write the program's progress.py back: %v", err)
	}
	record := filepath.Join(dir, filepath.FromSlash(RecordFile))
	body := strings.Replace(read(t, dir, RecordFile), "prefix = 'ex'", "prefix = '../x'", 1)
	if err := os.WriteFile(record, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Refresh(dir, false); err == nil {
		t.Error("a record whose program prefix leaves programs/ was refreshed")
	}
}

// TestTheSecondProgramIsRefusedByThePublicCheck commits nothing: it runs the scaffolded tools/public_check.py on a
// two-program project holding a copy of the second program, which must fail, and passes without it.
func TestTheSecondProgramIsRefusedByThePublicCheck(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	expansion := []byte("not an executable, but the expansion's file all the same")
	sum := sha256.Sum256(expansion)
	o := twoPrograms(t)
	o.Programs[0].Target.SHA256 = hex.EncodeToString(sum[:])
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, o); err != nil {
		t.Fatal(err)
	}
	check := func() ([]byte, error) {
		return exec.Command(python, "-I", filepath.Join(dir, "tools", "public_check.py"), "--dir", dir).CombinedOutput()
	}
	if out, err := check(); err != nil {
		t.Fatalf("public_check.py on the new project: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "programs", "ex", "notes.txt"), expansion, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := check(); err == nil || !strings.Contains(string(out), "original exe") {
		t.Fatalf("a copy of the second program passed or was refused for another reason: %v\n%s", err, out)
	}
}

// TestASurveyKeepsAProgramOnlyWhenItsFolderHoldsIt merges a survey into the module file the scaffold wrote. A survey
// of a folder holding both programs, under the names the scaffold was given, keeps each program's compiler, tables,
// sources and confirmed kind; a survey of a folder without the second program drops its entry.
func TestASurveyKeepsAProgramOnlyWhenItsFolderHoldsIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	old, err := survey.Unmarshal([]byte(read(t, dir, ".reddington/modules.toml")))
	if err != nil {
		t.Fatal(err)
	}
	game := survey.Module{File: "GAME.EXE", Format: "pe", Kind: survey.KindUnknown, Why: "surveyed"}
	ex := survey.Module{File: "EXPANSION.EXE", Format: "pe", Kind: survey.KindUnknown, Why: "surveyed"}
	both := survey.Merge(old, "GAME.EXE", []survey.Module{ex, game})
	if len(both.Dropped) != 0 || len(both.Modules) != 2 {
		t.Fatalf("a survey of both: %+v", both)
	}
	for _, e := range both.Modules {
		if !e.Confirmed || e.Kind != "game" || e.Compiler != "msvc-6.0-8168" || e.Sources == "" || e.Tables == "" {
			t.Errorf("a survey of both lost what the scaffold wrote for %s: %+v", e.File, e)
		}
	}
	one := survey.Merge(old, "GAME.EXE", []survey.Module{game})
	if len(one.Modules) != 1 || len(one.Dropped) != 1 || one.Dropped[0] != "EXPANSION.EXE" {
		t.Errorf("a survey of a folder without the second program: %+v", one)
	}

	// A program in a subfolder of the game's folder is given its path, as a survey writes it, with name=.
	o := twoPrograms(t)
	o.Programs[0].Target.Name = "LOA/EXPANSION.EXE"
	sub := filepath.Join(t.TempDir(), "out")
	if _, err := Write(sub, o); err != nil {
		t.Fatalf("a program in a subfolder: %v", err)
	}
	if old, err = survey.Unmarshal([]byte(read(t, sub, ".reddington/modules.toml"))); err != nil {
		t.Fatal(err)
	}
	ex.File = "LOA/EXPANSION.EXE"
	nested := survey.Merge(old, "GAME.EXE", []survey.Module{game, ex})
	if len(nested.Dropped) != 0 || len(nested.Modules) != 2 || nested.Modules[1].Compiler != "msvc-6.0-8168" ||
		nested.Modules[1].Sources != "programs/ex/src/**/*.cpp" {
		t.Errorf("a survey of a folder with the program in a subfolder: %+v", nested)
	}
}

func TestWhatCannotBeASecondProgramIsRefused(t *testing.T) {
	for name, change := range map[string]func(*Options){
		"the target's prefix":     func(o *Options) { o.Programs[0].Prefix = o.Prefix },
		"a bad prefix":            func(o *Options) { o.Programs[0].Prefix = "Ex-1" },
		"the target's name":       func(o *Options) { o.Programs[0].Target.Name = "game.exe" },
		"no Ghidra starts":        func(o *Options) { o.Programs[0].Ghidra = nil },
		"no title":                func(o *Options) { o.Programs[0].Title = " " },
		"an unknown code area":    func(o *Options) { o.Programs[0].Target.CodeEnd = o.Programs[0].Target.CodeStart },
		"a device prefix":         func(o *Options) { o.Programs[0].Prefix = "lpt1" },
		"a name above the folder": func(o *Options) { o.Programs[0].Target.Name = "../EVIL.EXE" },
		"an absolute name":        func(o *Options) { o.Programs[0].Target.Name = "/EVIL.EXE" },
		"a backslash name":        func(o *Options) { o.Programs[0].Target.Name = `LOA\EVIL.EXE` },
		"a dot part":              func(o *Options) { o.Programs[0].Target.Name = "LOA/../EVIL.EXE" },
		"the target's file":       func(o *Options) { o.Programs[0].Target.SHA256 = strings.ToUpper(o.Target.SHA256) },
		"not runnable":            func(o *Options) { o.Programs[0].Profile.Runnable = false },
		"a 16-bit compiler": func(o *Options) {
			p, ok := family.Lookup("msc-7.0")
			if !ok {
				t.Fatal("no profile msc-7.0")
			}
			o.Programs[0].Profile = p
		},
		"two with one prefix": func(o *Options) {
			p := o.Programs[0]
			p.Target.Name = "THIRD.EXE"
			o.Programs = append(o.Programs, p)
		},
	} {
		o := twoPrograms(t)
		change(&o)
		if _, err := Write(filepath.Join(t.TempDir(), "out"), o); err == nil {
			t.Errorf("%s: a second program was accepted", name)
		}
	}
}

// TestEachProgramIsCountedOnItsOwn runs the scaffolded tools/progress.py on a two-program repository whose programs
// have a matched function at the same address and curated tables: the report counts one in each program, and each
// program's own run (the target's tools/progress.py, and programs/ex/tools/progress.py) counts only its sources, with
// its own code end.
func TestEachProgramIsCountedOnItsOwn(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"src/gm_00401000.cpp":             "// 0x00401000 MATCH flags=/O2 size=32\nvoid f() {}\n",
		"programs/ex/src/ex_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=64\nvoid g() {}\n",
		"tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401020,32,program,fn_00401000\n" +
			"0x00401020,0x00409000,32736,program,fn_00401020\n0x00409000,0x0040a000,4096,program,fn_00409000\n",
		"programs/ex/tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401040,64,program,fn_00401000\n" +
			"0x00401040,0x00406000,20416,program,fn_00401040\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, filepath.FromSlash(name))), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(script string) map[string]any {
		t.Helper()
		out := filepath.Join(t.TempDir(), "progress.json")
		argv := []string{"-I", filepath.Join(dir, filepath.FromSlash(script)), "--output", out, "--commit", "abc",
			"--generated", "now"}
		if b, err := exec.Command(python, argv...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", script, err, b)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var report map[string]any
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	report := run("tools/progress.py")
	programs, _ := report["programs"].(map[string]any)
	rows, _ := programs["rows"].([]any)
	matched := map[string]float64{}
	for _, r := range rows {
		row := r.(map[string]any)
		matched[row["file"].(string)], _ = row["matched_bytes"].(float64)
	}
	if matched["GAME.EXE"] != 32 || matched["EXPANSION.EXE"] != 64 {
		t.Errorf("the programs' matched bytes are %v; want GAME.EXE 32 and EXPANSION.EXE 64", matched)
	}
	overall := func(r map[string]any, key string) float64 {
		o, _ := r["overall"].(map[string]any)
		v, _ := o[key].(float64)
		return v
	}
	if got := overall(report, "matched_bytes"); got != 32 {
		t.Errorf("the target's own run counts %v matched bytes; want 32, its source alone", got)
	}
	second := run("programs/ex/tools/progress.py")
	if got := overall(second, "matched_bytes"); got != 64 {
		t.Errorf("the second program's own run counts %v matched bytes; want 64, its source alone", got)
	}
	if got := overall(second, "program_bytes"); got == 0 || got > 0x5000 {
		t.Errorf("the second program's own run counts %v program bytes; want at most its 20,480 bytes of code", got)
	}
}
