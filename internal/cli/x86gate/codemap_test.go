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

func TestMapNeedsTheCompilerAndWritesAndChecksBothTables(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "T.EXE")
	data := x86fixture.PEProgram(0x400000, 0x10, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := bytes.Repeat([]byte{0xCC}, 0x10)
		c[0], c[8] = 0xC3, 0xC3
		return c
	})
	list := filepath.Join(dir, "ghidra_functions.txt")
	if os.WriteFile(exe, data, 0o600) != nil || os.WriteFile(list, []byte("0x00401000\n"), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	out, cands := filepath.Join(dir, "functions.csv"), filepath.Join(dir, "candidates.csv")
	args := []string{"map", "--target", exe, "--ghidra", list, "--out", out, "--candidates", cands}
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 3 || !strings.Contains(stderr.String(), "--compiler") {
		t.Fatalf("without --compiler: exit %d, %q", code, stderr.String())
	}
	args = append(args, "--compiler", "msvc-5.0-sp3")
	stdout.Reset()
	if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 0 {
		t.Fatalf("write: exit %d, %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 functions") || !strings.Contains(stdout.String(), "1 candidates") {
		t.Errorf("summary %q", stdout.String())
	}
	if code := run(append(args, "--check"), &stdout, &stderr, gate.ExecRunner{}); code != 0 {
		t.Fatalf("check of fresh tables: exit %d", code)
	}
	if err := os.WriteFile(cands, []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(append(args, "--check"), &stdout, &stderr, gate.ExecRunner{}); code != 1 {
		t.Fatalf("check of a changed table: exit %d", code)
	}
}
