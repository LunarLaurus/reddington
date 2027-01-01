package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family"
)

// writeProgram writes a stand-in compiler program and returns its path.
func writeProgram(t *testing.T, dir, name string, body []byte) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheFlagWinsThenTheProfilesVariableThenTheProfilesOwnPrograms(t *testing.T) {
	dir := t.TempDir()
	prof, fam, err := profileFor("msc-7.0", "")
	if err != nil {
		t.Fatal(err)
	}
	inDir := writeProgram(t, dir, "msc7-r.exe", []byte("uc_open"))
	fromEnv := writeProgram(t, t.TempDir(), "elsewhere.exe", []byte("uc_open"))
	fromFlag := writeProgram(t, t.TempDir(), "mine.exe", []byte("uc_open"))

	got, err := programFor(prof, fam, Config{CompilerDir: dir})
	if err != nil || got.Path != inDir || got.Source != "the profile" {
		t.Fatalf("from the compiler directory: %+v, %v", got, err)
	}
	t.Setenv("REDDINGTON_COMPILER_MSC_7_0", fromEnv)
	got, err = programFor(prof, fam, Config{CompilerDir: dir})
	if err != nil || got.Path != fromEnv || got.Source != "REDDINGTON_COMPILER_MSC_7_0" {
		t.Fatalf("from the variable: %+v, %v", got, err)
	}
	got, err = programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: fromFlag})
	if err != nil || got.Path != fromFlag || got.Source != "--compiler-program" {
		t.Fatalf("from the flag: %+v, %v", got, err)
	}
}

func TestANamedProgramThatIsMissingIsRefusedAndNamesWhereItCameFrom(t *testing.T) {
	prof, fam, _ := profileFor("msc-7.0", "")
	t.Setenv("REDDINGTON_COMPILER_MSC_7_0", filepath.Join(t.TempDir(), "gone.exe"))
	_, err := programFor(prof, fam, Config{CompilerDir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "REDDINGTON_COMPILER_MSC_7_0") {
		t.Fatalf("a missing program named by the variable was not refused with its source: %v", err)
	}
}

func TestTheRecompiledNameIsPreferredAndTheBuildMadeBeforeTheRenameStillRuns(t *testing.T) {
	prof, fam, _ := profileFor("msc-7.0", "")
	dir := t.TempDir()
	old := writeProgram(t, dir, "MSC7.EXE", []byte("uc_open MSC7_PROFILE"))
	got, err := programFor(prof, fam, Config{CompilerDir: dir})
	if err != nil || got.Path != old || !got.Recompiled {
		t.Fatalf("the build named msc7.exe was not found whatever its case: %+v, %v", got, err)
	}
	renamed := writeProgram(t, dir, "msc7-r.exe", []byte("uc_open"))
	if got, err = programFor(prof, fam, Config{CompilerDir: dir}); err != nil || got.Path != renamed {
		t.Fatalf("msc7-r.exe was not preferred: %+v, %v", got, err)
	}
}

func TestWhatAProgramIsIsReadFromItsMarkers(t *testing.T) {
	prof, fam, _ := profileFor("borland-4.52", "")
	dir := t.TempDir()
	writeProgram(t, dir, "BIN/BCC32.EXE", []byte("Borland C++ 4.52"))
	got, err := programFor(prof, fam, Config{CompilerDir: dir})
	if err != nil || got.Recompiled || got.Known != nil {
		t.Fatalf("the original BCC32 was not taken as the original: %+v, %v", got, err)
	}
	r := writeProgram(t, t.TempDir(), "bcc452-r.exe", []byte("Borland C++ 4.52 uc_open"))
	if got, err = programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: r}); err != nil || !got.Recompiled {
		t.Fatalf("the recompiled BCC32 was not taken as recompiled: %+v, %v", got, err)
	}
}

func TestTheCompilerKindSaysWhatAProgramIsWithoutMarkers(t *testing.T) {
	prof, fam, _ := profileFor("borland-4.52", "")
	dir := t.TempDir()
	// A wrapper script around a recompiled compiler carries none of Anachron-R's marker strings.
	wrapper := writeProgram(t, t.TempDir(), "bcc452-wrapper.sh", []byte("#!/bin/sh\nexec bcc452-r \"$@\"\n"))
	original := writeProgram(t, t.TempDir(), "BCC32.EXE", []byte("Borland C++ 4.52"))
	marked := writeProgram(t, t.TempDir(), "bcc452-r.exe", []byte("Borland C++ 4.52 uc_open"))

	if got, err := programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: wrapper}); err != nil || got.Recompiled {
		t.Fatalf("with no kind a wrapper without markers is the original compiler: %+v, %v", got, err)
	}
	if got, err := programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: wrapper, CompilerKind: KindRecompiled}); err != nil ||
		!got.Recompiled {
		t.Fatalf("--compiler-kind recompiled did not make the wrapper a recompiled compiler: %+v, %v", got, err)
	}
	if got, err := programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: marked, CompilerKind: KindOriginal}); err != nil ||
		got.Recompiled {
		t.Fatalf("--compiler-kind original did not win over the markers: %+v, %v", got, err)
	}
	for _, kind := range []string{KindAuto, ""} {
		if got, err := programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: marked, CompilerKind: kind}); err != nil ||
			!got.Recompiled {
			t.Fatalf("kind %q must keep the marker detection: %+v, %v", kind, got, err)
		}
	}
	if got, err := programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: original, CompilerKind: KindRecompiled}); err != nil ||
		!got.Recompiled {
		t.Fatalf("the kind is the operator's word for an unmeasured program: %+v, %v", got, err)
	}
	if _, err := programFor(prof, fam, Config{CompilerDir: dir, CompilerProgram: wrapper, CompilerKind: "native"}); err == nil ||
		!strings.Contains(err.Error(), "compiler kind") {
		t.Fatalf("an unknown kind was accepted: %v", err)
	}
}

func TestTheCompilerKindAlsoGovernsAProgramThatIsNotThereYet(t *testing.T) {
	prof, fam, _ := profileFor("borland-4.52", "")
	got, err := programFor(prof, fam, Config{CompilerDir: t.TempDir(), CompilerKind: KindRecompiled})
	if err != nil || !got.Recompiled {
		t.Fatalf("the fallback to the profile's first program ignored the kind: %+v, %v", got, err)
	}
}

func TestTheCompilerKindCannotContradictAMeasuredProgram(t *testing.T) {
	body := []byte("a measured recompiled compiler")
	sum := sha256.Sum256(body)
	saved := family.Known
	t.Cleanup(func() { family.Known = saved })
	family.Known = append(append([]family.KnownProgram{}, saved...), family.KnownProgram{SHA256: hex.EncodeToString(sum[:]),
		Family: "borland", Recompiled: true, Note: "test"})
	p := writeProgram(t, t.TempDir(), "bcc452-r.exe", body)
	prof, fam, _ := profileFor("borland-4.52", "")
	if _, err := programFor(prof, fam, Config{CompilerDir: t.TempDir(), CompilerProgram: p, CompilerKind: KindOriginal}); err == nil ||
		!strings.Contains(err.Error(), "measured") {
		t.Fatalf("a kind that contradicts the measured program was accepted: %v", err)
	}
	if got, err := programFor(prof, fam, Config{CompilerDir: t.TempDir(), CompilerProgram: p, CompilerKind: KindRecompiled}); err != nil ||
		!got.Recompiled || got.Known == nil {
		t.Fatalf("a kind that agrees with the measured program was refused: %+v, %v", got, err)
	}
}

func TestAMeasuredProgramOfAnotherFamilyOrProfileIsRefused(t *testing.T) {
	body := []byte("a measured compiler")
	sum := sha256.Sum256(body)
	saved := family.Known
	t.Cleanup(func() { family.Known = saved })
	family.Known = append(append([]family.KnownProgram{}, saved...), family.KnownProgram{SHA256: hex.EncodeToString(sum[:]),
		Family: "msvc", Profile: "msvc-5.0-sp3", Note: "test"})
	p := writeProgram(t, t.TempDir(), "cl.exe", body)

	prof, fam, _ := profileFor("borland", "")
	if _, err := programFor(prof, fam, Config{CompilerDir: t.TempDir(), CompilerProgram: p}); err == nil ||
		!strings.Contains(err.Error(), "msvc compiler") {
		t.Fatalf("a Visual C++ program was accepted for Borland: %v", err)
	}
	prof, fam, _ = profileFor("msvc-6.0-8168", "")
	if _, err := programFor(prof, fam, Config{CompilerDir: t.TempDir(), CompilerProgram: p}); err == nil ||
		!strings.Contains(err.Error(), "msvc-5.0-sp3") {
		t.Fatalf("a Visual C++ 5.0 program was accepted for 6.0: %v", err)
	}
	prof, fam, _ = profileFor("", "coff")
	got, err := programFor(prof, fam, Config{CompilerDir: t.TempDir(), CompilerProgram: p})
	if err != nil || got.Known == nil || got.Known.Profile != "msvc-5.0-sp3" {
		t.Fatalf("the generic profile did not accept and identify it: %+v, %v", got, err)
	}
}

func TestARecompiledBorlandIsGivenDriveCAndItsFolder(t *testing.T) {
	dir := t.TempDir()
	prog := program{Path: filepath.Join(dir, "BIN", "bcc452-r.exe"), Recompiled: true}
	name, args, env, err := buildCommand(families["borland"], prog, "native", dir, ".x86gate-1/out.obj", "src/f.cpp",
		[]string{"-3"}, []string{"include"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-c", "-3", "-Iinclude", "-IC:/INCLUDE", "-o.x86gate-1/out.obj", "src/f.cpp"}
	if name != filepath.ToSlash(prog.Path) || strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("command %s %q, want args %q", name, args, want)
	}
	// bcc*-r reads the folder from BORLAND, cpp32-r from TOOLSET.
	if folder := filepath.ToSlash(dir); len(env) != 2 || env[0] != "BORLAND="+folder || env[1] != "TOOLSET="+folder {
		t.Fatalf("environment %q", env)
	}
}

// plainRunner can run a command but cannot set variables.
type plainRunner struct{}

func (plainRunner) Run(context.Context, string, []string) ([]byte, error) { return nil, nil }

func TestARunnerThatCannotSetVariablesIsRefusedForAProgramThatNeedsThem(t *testing.T) {
	if _, err := runCommand(context.Background(), plainRunner{}, isolation{}, "bcc452-r", nil, []string{"BORLAND=/bc"}); err == nil {
		t.Fatal("the variable the program needs was dropped without a word")
	}
	if _, err := runCommand(context.Background(), plainRunner{}, isolation{}, "BCC32.EXE", nil, nil); err != nil {
		t.Fatalf("a program that needs no variables was refused: %v", err)
	}
}

func TestTheSixteenBitCompilerIsToldWhereItsToolsetIs(t *testing.T) {
	cfg := workspace16(t, program16(true))
	_, stub := check16Verdict(t, cfg, module16())
	want := "TOOLSET=" + cfg.CompilerDir + "/toolset"
	if len(stub.env) != 1 || stub.env[0] != want {
		t.Fatalf("environment %q, want %q", stub.env, want)
	}
}
