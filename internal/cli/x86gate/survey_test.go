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

func surveyFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	code := func([]uint32) []byte { return make([]byte, 16) }
	files := map[string][]byte{
		"GAME.EXE":   x86fixture.PEProgram(0x400000, 16, 0, "ENGINE.DLL", []string{"Start"}, code),
		"ENGINE.DLL": x86fixture.PEProgram(0x10000000, 16, 0, "KERNEL32.dll", []string{"ExitProcess"}, code),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSurveyWritesTheModuleFileAndChecksIt(t *testing.T) {
	dir := surveyFolder(t)
	out := filepath.Join(t.TempDir(), ".reddington", "modules.toml")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"survey", "--dir", dir, "--target", "GAME.EXE", "--out", out}, &stdout, &stderr,
		gate.ExecRunner{}); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "file = 'ENGINE.DLL'") || !strings.Contains(stdout.String(), "2 modules: 2 binary") {
		t.Fatalf("file:\n%s\nstdout: %s", body, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"survey", "--dir", dir, "--target", "GAME.EXE", "--out", out, "--check"}, &stdout, &stderr,
		gate.ExecRunner{}); code != 0 {
		t.Fatalf("a current file fails the check: exit %d, %s", code, stdout.String())
	}
	if err := os.WriteFile(out, append(body, []byte("# a hand edit\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := run([]string{"survey", "--dir", dir, "--target", "GAME.EXE", "--out", out, "--check"}, &stdout, &stderr,
		gate.ExecRunner{}); code != 1 || !strings.Contains(stdout.String(), "not current") {
		t.Fatalf("a changed file passes the check: exit %d, %s", code, stdout.String())
	}
}

func TestSurveyRefusesMissingArguments(t *testing.T) {
	for name, args := range map[string][]string{
		"no arguments":   {"survey"},
		"missing target": {"survey", "--dir", surveyFolder(t), "--target", "NONE.EXE", "--out", "x.toml"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 3 || !strings.HasPrefix(stderr.String(), "ERROR survey") {
			t.Errorf("%s: exit %d, %q", name, code, stderr.String())
		}
	}
}
