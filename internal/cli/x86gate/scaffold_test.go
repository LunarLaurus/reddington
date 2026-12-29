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

func TestScaffoldRefusesMissingArgumentsAndUnknownCompilers(t *testing.T) {
	cases := map[string][]string{
		"no arguments":     {"scaffold"},
		"unknown compiler": {"scaffold", "--out", t.TempDir(), "--target", "x.exe", "--compiler", "nope", "--ghidra", "g"},
		"missing target": {"scaffold", "--out", t.TempDir(), "--target", t.TempDir() + "/none.exe", "--compiler",
			"msvc-5.0-sp3", "--ghidra", "g"},
	}
	for name, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 3 {
			t.Errorf("%s: exit %d, want 3", name, code)
		}
		if !strings.HasPrefix(stderr.String(), "ERROR scaffold") {
			t.Errorf("%s: %q does not name the scaffold", name, stderr.String())
		}
	}
}

func TestScaffoldRefreshChecksAndRewritesTheTemplatesFiles(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "GAME.EXE")
	code := func([]uint32) []byte { return make([]byte, 16) }
	if err := os.WriteFile(exe, x86fixture.PEProgram(0x400000, 16, 0, "KERNEL32.dll", []string{"ExitProcess"}, code),
		0o644); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dir, "ghidra.txt")
	if err := os.WriteFile(list, []byte("0x00401000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "game-decomp")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scaffold", "--out", out, "--target", exe, "--compiler", "msvc-5.0-sp3", "--ghidra", list,
		"--id", "game-decomp", "--title", "Game", "--publisher", "Maker", "--owner", "someone", "--prefix", "gm"},
		&stdout, &stderr, gate.ExecRunner{}); code != 0 {
		t.Fatalf("scaffold: exit %d, %s", code, stderr.String())
	}
	check := func(want int, says string) {
		t.Helper()
		stdout.Reset()
		if code := run([]string{"scaffold", "--refresh", out, "--check"}, &stdout, &stderr, gate.ExecRunner{}); code != want ||
			!strings.Contains(stdout.String(), says) {
			t.Fatalf("check: exit %d (want %d), %q, %s", code, want, stdout.String(), stderr.String())
		}
	}
	check(0, "PASS")
	if err := os.WriteFile(filepath.Join(out, "site", "style.css"), []byte("body {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(1, "site/style.css")
	stdout.Reset()
	if code := run([]string{"scaffold", "--refresh", out}, &stdout, &stderr, gate.ExecRunner{}); code != 0 ||
		!strings.Contains(stdout.String(), "refreshed or removed 1 files (the template has 10): site/style.css") {
		t.Fatalf("refresh: exit %d, %q", code, stdout.String())
	}
	check(0, "PASS")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scaffold", "--check"}, &stdout, &stderr, gate.ExecRunner{}); code == 0 ||
		!strings.Contains(stderr.String(), "--check goes with --refresh") {
		t.Fatalf("--check alone must say what it needs: exit %d, %q", code, stderr.String())
	}
}
