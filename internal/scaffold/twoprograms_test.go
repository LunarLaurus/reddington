package scaffold

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/survey"
	"reddington/internal/layout"
)

// twoPrograms is options for a repository of two game programs, the target GAME.EXE and EXPANSION.EXE, which loads at
// the same address as the target does.
func twoPrograms(t *testing.T) Options {
	t.Helper()
	o := options(t, "msvc-6.0-8168")
	// A version's file records the whole hash, so these are stand-ins of the full length.
	o.Target.SHA256 = strings.Repeat("a", 64)
	second, err := ReadTarget(writePE(t, t.TempDir(), 0x401e), strings.Repeat("c", 64))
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
	if got := read(t, dir, "targets/base/ex/ghidra_functions.txt"); !strings.HasSuffix(got, "0x00401000\n0x00401040\n") ||
		!strings.Contains(got, "EXPANSION.EXE") {
		t.Errorf("the second program's Ghidra list is wrong:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "targets", "base", "ex", "src", ".gitkeep")); err != nil {
		t.Error("the second program's source folder was not written")
	}
	f, err := survey.Unmarshal([]byte(read(t, dir, "targets/base/modules.toml")))
	if err != nil {
		t.Fatal(err)
	}
	if f.Target != "GAME.EXE" || len(f.Modules) != 2 {
		t.Fatalf("modules.toml: %+v", f)
	}
	game, ex := f.Modules[0], f.Modules[1]
	if game.File != "GAME.EXE" || game.Kind != "binary" || !game.Confirmed || game.Tables != "targets/base/gm/tables" ||
		game.Sources != "targets/base/gm/src/**/*.cpp" || game.Compiler != "msvc-6.0-8168" || game.CodeBytes != 0x9000 {
		t.Errorf("the target's entry: %+v", game)
	}
	if ex.File != "EXPANSION.EXE" || ex.Kind != "binary" || !ex.Confirmed || ex.Tables != "targets/base/ex/tables" ||
		ex.Sources != "targets/base/ex/src/**/*.cpp" || ex.Description != "The Expansion" || ex.CodeBytes != 0x5000 {
		t.Errorf("the second program's entry: %+v", ex)
	}
	var r layout.Record
	if err := toml.Unmarshal([]byte(read(t, dir, RecordFile)), &r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.SHA256, ",") != strings.Repeat("a", 64)+","+strings.Repeat("c", 64) {
		t.Errorf("the record lists %v; want both programs' hashes for the public check", r.SHA256)
	}
	if len(r.Versions) != 1 || len(r.Versions[0].Files) != 2 || r.Versions[0].Files[1].Exe != "EXPANSION.EXE" ||
		r.Versions[0].Files[1].Prefix != "ex" || r.Versions[0].Files[1].Flags != "/O2" ||
		r.Versions[0].Files[1].CodeEnd != "0x406000" {
		t.Errorf("the record's version: %+v", r.Versions)
	}
}

func TestAOneProgramProjectIsWrittenAsBefore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	res, err := Write(dir, options(t, "msvc-6.0-8168"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range res.Files {
		if name == ".reddington/modules.toml" || strings.HasPrefix(name, "targets/") {
			t.Errorf("a project of one program got %s", name)
		}
	}
	if s := read(t, dir, RecordFile); strings.Contains(s, "[[version]]") {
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
	modulesBefore := read(t, dir, "targets/base/modules.toml")
	listBefore := read(t, dir, "targets/base/ex/ghidra_functions.txt")
	owned := filepath.Join(dir, filepath.FromSlash(Owned[0]))
	if err := os.WriteFile(owned, []byte("changed by hand\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := Refresh(dir, false)
	if err != nil || len(changed) != 1 || changed[0] != Owned[0] {
		t.Fatalf("refresh: %v %v; want only %s", changed, err, Owned[0])
	}
	if read(t, dir, RecordFile) != recordBefore || read(t, dir, "targets/base/modules.toml") != modulesBefore ||
		read(t, dir, "targets/base/ex/ghidra_functions.txt") != listBefore {
		t.Error("a refresh changed the record, the module file or the program's Ghidra list")
	}
	if _, err := os.Stat(filepath.Join(dir, "targets", "base", "ex", "src", ".gitkeep")); err != nil {
		t.Error("a refresh removed the program's source folder")
	}
}

// TestARecordWhoseProgramPrefixLeavesProgramsIsRefused keeps a program's folder inside targets/.
func TestARecordWhoseProgramPrefixLeavesProgramsIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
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

// TestTheSecondProgramIsRefusedByThePublicCheck commits nothing: it runs the public check on a
// two-program project holding a copy of the second program, which must fail, and passes without it.
func TestTheSecondProgramIsRefusedByThePublicCheck(t *testing.T) {
	expansion := []byte("not an executable, but the expansion's file all the same")
	sum := sha256.Sum256(expansion)
	o := twoPrograms(t)
	o.Programs[0].Target.SHA256 = hex.EncodeToString(sum[:])
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, o); err != nil {
		t.Fatal(err)
	}
	check := func() (string, int) {
		stdout, errs, code := toolIn(t, dir, "public-check", "--dir", dir)
		return stdout + errs, code
	}
	if out, code := check(); code != 0 {
		t.Fatalf("public-check on the new project: exit %d\n%s", code, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "targets", "base", "ex", "notes.txt"), expansion, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := check(); code != 1 || !strings.Contains(out, "original exe") {
		t.Fatalf("a copy of the second program passed or was refused for another reason: exit %d\n%s", code, out)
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
	old, err := survey.Unmarshal([]byte(read(t, dir, "targets/base/modules.toml")))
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
		if !e.Confirmed || e.Kind != "binary" || e.Compiler != "msvc-6.0-8168" || e.Sources == "" || e.Tables == "" {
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
	if old, err = survey.Unmarshal([]byte(read(t, sub, "targets/base/modules.toml"))); err != nil {
		t.Fatal(err)
	}
	ex.File = "LOA/EXPANSION.EXE"
	nested := survey.Merge(old, "GAME.EXE", []survey.Module{game, ex})
	if len(nested.Dropped) != 0 || len(nested.Modules) != 2 || nested.Modules[1].Compiler != "msvc-6.0-8168" ||
		nested.Modules[1].Sources != "targets/base/ex/src/**/*.cpp" {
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

// TestEachProgramIsCountedOnItsOwn counts a two-program repository whose programs have a matched function at the same
// address and curated tables: each program's report counts its own.
func TestEachProgramIsCountedOnItsOwn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	putFiles(t, dir, map[string]string{
		"targets/base/gm/src/gm_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=32\nvoid f() {}\n",
		"targets/base/ex/src/ex_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=64\nvoid g() {}\n",
		"targets/base/gm/tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401020,32,program,fn_00401000\n" +
			"0x00401020,0x00409000,32736,program,fn_00401020\n0x00409000,0x0040a000,4096,program,fn_00409000\n",
		"targets/base/ex/tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401040,64,program,fn_00401000\n" +
			"0x00401040,0x00406000,20416,program,fn_00401040\n",
	})
	out := t.TempDir()
	if _, errs, code := toolIn(t, dir, "progress", "--output", filepath.Join(out, "progress.json"), "--commit", "abc",
		"--generated", "now"); code != 0 {
		t.Fatalf("progress: exit %d\n%s", code, errs)
	}
	for prefix, want := range map[string]float64{"gm": 32, "ex": 64} {
		raw, err := os.ReadFile(filepath.Join(out, "targets", "base", prefix, "progress.json"))
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Overall map[string]any `json:"overall"`
		}
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if got := report.Overall["matched_bytes"]; got != want {
			t.Errorf("%s counts %v matched bytes; want %v", prefix, got, want)
		}
	}
}

// TestAddGivesARepositoryANewVersion adds a program to a version that the repository does not have yet.
func TestAddGivesARepositoryANewVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, twoPrograms(t)); err != nil {
		t.Fatal(err)
	}
	next := twoPrograms(t).Programs[0]
	next.Target.SHA256 = strings.Repeat("d", 64)
	a := Addition{Version: "1.1", VersionTitle: "Version 1.1", Programs: []Program{next}}
	folders, err := Add(dir, a)
	if err != nil || len(folders) != 1 || folders[0] != "targets/1.1/ex" {
		t.Fatalf("add: %v %v", folders, err)
	}
	if got := read(t, dir, "targets/1.1/modules.toml"); !strings.Contains(got, "targets/1.1/ex/src/**/*.cpp") {
		t.Errorf("the new version's module file:\n%s", got)
	}
	if out, errs, code := toolIn(t, dir, "function-list", "--check"); code != 0 {
		t.Errorf("function-list: exit %d\n%s%s", code, out, errs)
	}
	record := read(t, dir, RecordFile)
	if _, err := Add(dir, a); err == nil {
		t.Error("the same program was added twice")
	}
	if read(t, dir, RecordFile) != record {
		t.Error("a refused addition changed the record")
	}
}
