package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

// scaffoldFiles writes two small PE programs and a Ghidra list for each into dir.
func scaffoldFiles(t *testing.T, dir string) (game, expansion, gameList, expansionList string) {
	t.Helper()
	code := func(n int) func([]uint32) []byte { return func([]uint32) []byte { return make([]byte, n) } }
	write := func(name string, body []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	game = write("GAME.EXE", x86fixture.PEProgram(0x400000, 16, 0, "KERNEL32.dll", []string{"ExitProcess"}, code(16)))
	expansion = write("EXP.EXE", x86fixture.PEProgram(0x400000, 32, 0, "KERNEL32.dll", []string{"ExitProcess"}, code(32)))
	return game, expansion, write("game.txt", []byte("0x00401000\n")), write("exp.txt", []byte("0x00401000\n0x00401010\n"))
}

func TestScaffoldWritesASecondProgramFromProgram(t *testing.T) {
	dir := t.TempDir()
	game, exp, gameList, expList := scaffoldFiles(t, dir)
	out := filepath.Join(dir, "game-decomp")
	var stdout, stderr bytes.Buffer
	args := []string{"scaffold", "--out", out, "--target", game, "--compiler", "msvc-6.0-8168", "--ghidra", gameList,
		"--id", "game-decomp", "--title", "Game", "--publisher", "Maker", "--owner", "someone", "--prefix", "gm",
		"--program", exp + ",title=The Expansion,prefix=ex,compiler=msvc-6.0-8168,ghidra=" + expList + ",name=EXPANSION.EXE"}
	if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 0 {
		t.Fatalf("scaffold: exit %d, %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "program EXPANSION.EXE (The Expansion) below targets/base/ex: 2 Ghidra functions") {
		t.Errorf("the second program is not reported: %q", stdout.String())
	}
	modules, err := os.ReadFile(filepath.Join(out, "targets", "base", "modules.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(modules), "file = 'EXPANSION.EXE'") ||
		!strings.Contains(string(modules), "sources = 'targets/base/ex/src/**/*.cpp'") {
		t.Errorf("modules.toml does not name the second program:\n%s", modules)
	}
	stdout.Reset()
	if code := run([]string{"scaffold", "--refresh", out, "--check"}, &stdout, &stderr, gate.ExecRunner{}); code != 0 ||
		!strings.Contains(stdout.String(), "PASS: the template's 10 files are current") {
		t.Fatalf("refresh --check of the new project: exit %d, %q %s",
			code, stdout.String(), stderr.String())
	}
}

// A folder that is no git checkout is refused by the move itself: the command is on.
func TestScaffoldMigrateRunsTheMove(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scaffold", "--migrate", t.TempDir()}, &stdout, &stderr, gate.ExecRunner{}); code == 0 ||
		!strings.Contains(stderr.String(), "is not a git checkout") {
		t.Fatalf("exit %d, %q", code, stderr.String())
	}
}

func TestScaffoldRefusesABadProgram(t *testing.T) {
	dir := t.TempDir()
	game, exp, gameList, expList := scaffoldFiles(t, dir)
	base := []string{"scaffold", "--target", game, "--compiler", "msvc-6.0-8168", "--ghidra", gameList,
		"--id", "game-decomp", "--title", "Game", "--publisher", "Maker", "--owner", "someone", "--prefix", "gm"}
	for name, spec := range map[string]string{
		"no executable":       "title=T,prefix=ex,compiler=msvc-6.0-8168,ghidra=" + expList,
		"an unknown key":      exp + ",title=T,prefix=ex,compiler=msvc-6.0-8168,ghidra=" + expList + ",colour=red",
		"a key twice":         exp + ",title=T,prefix=ex,prefix=ey,compiler=msvc-6.0-8168,ghidra=" + expList,
		"no ghidra":           exp + ",title=T,prefix=ex,compiler=msvc-6.0-8168",
		"an unknown profile":  exp + ",title=T,prefix=ex,compiler=nope,ghidra=" + expList,
		"the target's prefix": exp + ",title=T,prefix=gm,compiler=msvc-6.0-8168,ghidra=" + expList,
		"a trailing comma":    exp + ",title=T,prefix=ex,compiler=msvc-6.0-8168,ghidra=" + expList + ",",
		"the target again":    game + ",title=T,prefix=ex,compiler=msvc-6.0-8168,ghidra=" + expList + ",name=OTHER.EXE",
		"a name with a path":  exp + ",title=T,prefix=ex,compiler=msvc-6.0-8168,ghidra=" + expList + ",name=../evil.exe",
		"a device prefix":     exp + ",title=T,prefix=con,compiler=msvc-6.0-8168,ghidra=" + expList,
	} {
		var stdout, stderr bytes.Buffer
		args := append(append([]string{}, base...), "--out", filepath.Join(t.TempDir(), "out"), "--program", spec)
		if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code == 0 {
			t.Errorf("%s: a bad --program was accepted", name)
		} else if !strings.HasPrefix(stderr.String(), "ERROR scaffold") {
			t.Errorf("%s: %q does not name the scaffold", name, stderr.String())
		}
	}
}
