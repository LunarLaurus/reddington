package gate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
)

func TestNoProfileNameKeepsTheFormatDefault(t *testing.T) {
	for format, want := range map[string]string{"": "borland", "omf": "borland", "coff": "msvc"} {
		prof, fam, err := profileFor("", format)
		if err != nil {
			t.Fatalf("%q: %v", format, err)
		}
		if prof.ID != want || fam.Name() != want {
			t.Errorf("%q: got profile %s family %s, want %s", format, prof.ID, fam.Name(), want)
		}
	}
	if _, _, err := profileFor("", "elf"); err == nil || !strings.Contains(err.Error(), "not omf or coff") {
		t.Errorf("elf: got %v", err)
	}
}

func TestANamedProfileChoosesItsFamily(t *testing.T) {
	prof, fam, err := profileFor("msvc-7.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if prof.ID != "msvc-7.1" || fam.Name() != "msvc" || fam.ObjFormat() != "coff" {
		t.Errorf("got %s %s %s", prof.ID, fam.Name(), fam.ObjFormat())
	}
	if _, _, err := profileFor("msvc-7.1", "coff"); err != nil {
		t.Errorf("a matching --obj-format was refused: %v", err)
	}
}

func TestProfileRefusals(t *testing.T) {
	cases := map[string]struct{ compiler, format, want string }{
		"unknown":        {"borland-cpp-4.5", "", "is not known"},
		"frame":          {"watcom-10.6", "", "cannot be used"},
		"16-bit frame":   {"turbo-c-2.0", "", "16-bit"},
		"format clashes": {"msvc-7.1", "omf", "writes coff objects, not omf"},
	}
	for name, c := range cases {
		_, _, err := profileFor(c.compiler, c.format)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}

func TestRequiredFilesAreFoundWhateverTheirCase(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "Bin") // the family names "bin"; staged trees often hold "Bin"
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CL.EXE", "C1.DLL", "c1xx.dll", "C2.dll"} {
		if err := os.WriteFile(filepath.Join(bin, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	prof, fam, err := profileFor("msvc-6.0-sp5pp", "")
	if err != nil {
		t.Fatal(err)
	}
	prog, err := programFor(prof, fam, Config{CompilerDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	err = checkRequired(prof, prog, dir)
	if err == nil || !strings.Contains(err.Error(), "MSPDB60.DLL") {
		t.Fatalf("a missing MSPDB60.DLL was not named: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bin, "mspdb60.dll"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkRequired(prof, prog, dir); err != nil {
		t.Fatalf("a complete directory was refused: %v", err)
	}
	generic, _, _ := profileFor("", "coff")
	if err := checkRequired(generic, program{Path: filepath.Join(dir, "absent", "bin", "cl.exe")}, filepath.Join(dir, "absent")); err != nil {
		t.Fatalf("the generic profile checked files it does not list: %v", err)
	}
}

func TestTheCompilerMustStampTheProfilesCompID(t *testing.T) {
	sp5pp, _ := family.Lookup("msvc-6.0-sp5pp")
	if err := checkStamp(sp5pp, &object.Object{CompID: 0x00312354}); err != nil {
		t.Errorf("the profile's own C++ stamp was refused: %v", err)
	}
	err := checkStamp(sp5pp, &object.Object{CompID: 0x000b225f}) // another VC6 build's C++ compiler
	if err == nil || !strings.Contains(err.Error(), "stamped @comp.id 0x000b225f") {
		t.Errorf("another build's stamp: %v", err)
	}
	if err := checkStamp(sp5pp, &object.Object{}); err == nil || !strings.Contains(err.Error(), "carries no @comp.id") {
		t.Errorf("no stamp: %v", err)
	}
	generic, _ := family.Lookup("msvc")
	if err := checkStamp(generic, &object.Object{CompID: 0x000b225f}); err != nil {
		t.Errorf("the generic profile checked a stamp: %v", err)
	}
}

func TestAProfileWhoseCompilerStampsNothingRefusesAStampedObject(t *testing.T) {
	vc5, ok := family.Lookup("msvc-5.0-sp3")
	if !ok || !vc5.Runnable || !vc5.NoStamp {
		t.Fatalf("msvc-5.0-sp3 must be a runnable profile that stamps nothing: %+v", vc5)
	}
	if err := checkStamp(vc5, &object.Object{}); err != nil {
		t.Errorf("an unstamped object was refused: %v", err)
	}
	err := checkStamp(vc5, &object.Object{CompID: 0x000b225f})
	if err == nil || !strings.Contains(err.Error(), "writes no @comp.id") {
		t.Errorf("a stamped object under a no-stamp profile: %v", err)
	}
	ev, err := evidenceFor(vc5, []pe.RichEntry{{CompID: 0x00021c87, Count: 1}}, true)
	if err != nil || ev.Checked || !strings.Contains(ev.Line, "not checkable") {
		t.Errorf("evidence for a no-stamp profile: %+v, %v", ev, err)
	}
}

func TestTheVisualCPP41ProfileRunsAndStampsNothing(t *testing.T) {
	vc41, ok := family.Lookup("msvc-4.1")
	if !ok || !vc41.Runnable || !vc41.NoStamp || vc41.Family != "msvc" {
		t.Fatalf("msvc-4.1 must be a runnable profile that stamps nothing: %+v", vc41)
	}
	if err := checkStamp(vc41, &object.Object{CompID: 0x000b225f}); err == nil {
		t.Error("a stamped object was accepted under msvc-4.1")
	}
}

func TestEvidenceFromTheRichHeader(t *testing.T) {
	msvc71, _ := family.Lookup("msvc-7.1")
	sp5pp, _ := family.Lookup("msvc-6.0-sp5pp")
	borland, _ := family.Lookup("borland-4.52")
	ds2Like := []pe.RichEntry{{CompID: 0x00010000, Count: 499}, {CompID: 0x00600c05, Count: 362}}

	ev, err := evidenceFor(msvc71, ds2Like, true)
	if err != nil || !ev.Checked || !strings.Contains(ev.Line, "build 3077 (362 objects)") {
		t.Errorf("a matching header: %+v, %v", ev, err)
	}
	if _, err := evidenceFor(sp5pp, ds2Like, true); err == nil || !strings.Contains(err.Error(), "was not used to build") {
		t.Errorf("a contradicting header was not refused: %v", err)
	}
	ev, err = evidenceFor(sp5pp, nil, false)
	if err != nil || ev.Checked || !strings.Contains(ev.Line, "no Rich header") {
		t.Errorf("no header: %+v, %v", ev, err)
	}
	ev, err = evidenceFor(borland, ds2Like, true)
	if err != nil || ev.Checked || !strings.Contains(ev.Line, "no measured comp.id") {
		t.Errorf("a profile without comp.id: %+v, %v", ev, err)
	}
}

// A recompiled Visual C++ is told where its toolset is, and names the compiler's headers on its drive C:.
func TestARecompiledVisualCppIsGivenTOOLSETAndDriveC(t *testing.T) {
	dir := t.TempDir()
	prog := program{Path: filepath.Join(dir, "ms-vc-6.0-r"), Recompiled: true}
	_, args, env, err := buildCommand(families["msvc"], prog, "native", dir, "obj.tmp", "src/f.cpp", []string{"/O2"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"TOOLSET=" + filepath.ToSlash(abs)}; !slices.Equal(env, want) {
		t.Errorf("env = %q, want %q", env, want)
	}
	if !slices.Contains(args, "/IC:/include") {
		t.Errorf("args = %q: no /IC:/include", args)
	}
}

// A recompiled Visual C++ lives outside the compiler's folder, and the passes it loads are in that folder's BIN.
func TestARecompiledVisualCppFindsItsRequiredFilesInBin(t *testing.T) {
	prof, ok := family.Lookup("msvc-6.0-8168")
	if !ok {
		t.Fatal("no profile msvc-6.0-8168")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "BIN")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := program{Path: filepath.Join(t.TempDir(), "ms-vc-6.0-r"), Recompiled: true}
	if err := checkRequired(prof, prog, dir); err == nil {
		t.Fatal("a compiler folder with an empty BIN was accepted")
	}
	for _, name := range prof.Required {
		if err := os.WriteFile(filepath.Join(bin, strings.ToUpper(name)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkRequired(prof, prog, dir); err != nil {
		t.Errorf("checkRequired: %v", err)
	}
}
