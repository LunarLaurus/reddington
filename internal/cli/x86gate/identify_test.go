package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/x86fixture"
)

// oneStore writes a stores folder with one toolset whose one function is nowhere in the fixture programs.
func oneStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	code := []byte{0xb8, 1, 0, 0, 0, 0x90, 0x90, 0xc3}
	data, err := libmatch.EncodeStore(libmatch.Library{Name: "crt.lib", Functions: []libmatch.Candidate{
		{Name: "_one", Member: "a.obj", Code: code, Mask: make([]bool, len(code))},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "toolset"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "toolset", "crt.lib.sig.gz"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadStoresTriesBesideTheProgramOnlyWhenTheFlagWasNotGiven(t *testing.T) {
	stores := oneStore(t)
	release := t.TempDir()
	if err := os.Rename(stores, filepath.Join(release, "signatures")); err != nil {
		t.Fatal(err)
	}
	old := thisProgram
	defer func() { thisProgram = old }()
	thisProgram = func() (string, error) { return filepath.Join(release, "reddington"), nil }
	t.Chdir(t.TempDir())

	if sets, err := loadStores("signatures", false); err != nil || len(sets) != 1 {
		t.Fatalf("beside the program: %d toolsets, %v", len(sets), err)
	}
	if sets, err := loadStores("signatures", true); err == nil || len(sets) != 0 {
		t.Fatalf("a given directory that is missing: %d toolsets, %v", len(sets), err)
	}
}

func TestIdentifyPrintsTheLinkerAndTheRankingAndSurveyShowsTheSame(t *testing.T) {
	dir, stores := surveyFolder(t), oneStore(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"identify", "--target", filepath.Join(dir, "GAME.EXE"), "--stores", stores}, &stdout, &stderr,
		gate.ExecRunner{}); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	got := stdout.String()
	for _, want := range []string{"linker ", "no Rich header", "targets of near calls",
		" 1. toolset: 0 functions named, 0 by this toolset alone"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	stdout.Reset()
	out := filepath.Join(t.TempDir(), "modules.toml")
	if code := run([]string{"survey", "--dir", dir, "--target", "GAME.EXE", "--out", out, "--stores", stores}, &stdout,
		&stderr, gate.ExecRunner{}); code != 0 || !strings.Contains(stdout.String(), " 1. toolset: ") {
		t.Fatalf("survey exit %d: %s\n%s", code, stderr.String(), stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"survey", "--dir", dir, "--target", "GAME.EXE", "--out", out, "--stores",
		filepath.Join(stores, "none")}, &stdout, &stderr, gate.ExecRunner{}); code != 0 ||
		strings.Contains(stdout.String(), "linker ") {
		t.Fatalf("survey without stores: exit %d: %s", code, stdout.String())
	}
}

func TestSurveyDoesNotRankA16BitProgramAgainst32BitStores(t *testing.T) {
	target := filepath.Join(t.TempDir(), "GAME.EXE")
	code := []byte{0xb8, 1, 0, 0, 0, 0x90, 0x90, 0xc3}
	if err := os.WriteFile(target, x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: code}}, nil, nil, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		bits   int
		ranked bool
	}{"32-bit": {32, false}, "16-bit": {16, true}, "no width": {0, true}} {
		stores := t.TempDir()
		data, err := libmatch.EncodeStore(libmatch.Library{Name: "crt.lib", Bits: c.bits, Modules: 1,
			Segments: []libmatch.Shape{{Module: "one", Name: "_TEXT", Code: code, Mask: make([]bool, len(code))}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(stores, "toolset"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stores, "toolset", "crt.lib.sig.gz"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		if err := surveyIdentification(&stdout, target, stores, true); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Contains(stdout.String(), " 1. toolset: "); got != c.ranked {
			t.Errorf("%s: ranked %v:\n%s", name, got, stdout.String())
		}
	}
}

func TestIdentifyNamesAFunctionThatOnlyACallLeadsTo(t *testing.T) {
	text := func([]uint32) []byte {
		// call +8; ret; nop; nop; then the function of oneStore.
		return []byte{0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xb8, 1, 0, 0, 0, 0x90, 0x90, 0xc3}
	}
	target := filepath.Join(t.TempDir(), "GAME.EXE")
	if err := os.WriteFile(target, x86fixture.PEProgram(0x400000, 16, 0, "KERNEL32.dll", []string{"ExitProcess"}, text),
		0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"identify", "--target", target, "--stores", oneStore(t)}, &stdout, &stderr,
		gate.ExecRunner{}); code != 0 || !strings.Contains(stdout.String(), " 1. toolset: 1 functions named, 1 by this") {
		t.Fatalf("exit %d: %s\n%s", code, stderr.String(), stdout.String())
	}
}

func TestIdentifyRefusesAMissingTargetAndAFolderWithNoStore(t *testing.T) {
	dir := surveyFolder(t)
	for name, args := range map[string][]string{
		"--target":           {"identify"},
		"no signature store": {"identify", "--target", filepath.Join(dir, "GAME.EXE"), "--stores", t.TempDir()},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 3 || !strings.Contains(stderr.String(), name) {
			t.Errorf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
}
