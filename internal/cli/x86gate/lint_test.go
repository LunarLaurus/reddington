package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The switches of the project's own compiler pass; a switch that names a macro or a path stays refused.
func TestLintAllowsTheSwitchesOfTheProjectsCompiler(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	lint := func(flags string, extra ...string) (int, string) {
		source := "// 0x00411000 MATCH flags=" + flags + " size=3\nint a;\n"
		if err := os.WriteFile(filepath.Join(root, "src", "a.cpp"), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		args := append(append([]string{"lint", "--addresses", "0x410000-0x4e0000"}, extra...), root)
		return Main(args, &out, &errs), out.String() + errs.String()
	}
	if code, text := lint("/O2 /GX"); code != 1 || !strings.Contains(text, "the switch /O2") {
		t.Errorf("without a compiler: %d %s", code, text)
	}
	if code, text := lint("/O2 /GX /MD", "--compiler", "msvc-5.0-sp3"); code != 0 {
		t.Errorf("%d %s", code, text)
	}
	for _, bad := range []string{"/DX=1", "/Iother", "/FIother.h", "@more"} {
		if code, text := lint("/O2 "+bad, "--compiler", "msvc-5.0-sp3"); code != 1 {
			t.Errorf("%s: %d %s", bad, code, text)
		}
	}
	if code, text := lint("/O2", "--compiler", "nothing-1.0"); code == 0 || !strings.Contains(text, "not known") {
		t.Errorf("%d %s", code, text)
	}
}

func TestLintPassesPlainCodeAndRefusesAFixedAddress(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	lint := func(source string) (int, string) {
		if err := os.WriteFile(filepath.Join(root, "src", "a.cpp"), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		code := Main([]string{"lint", "--addresses", "0x410000-0x4e0000", root}, &out, &errs)
		return code, out.String() + errs.String()
	}
	if code, text := lint("int a;\n"); code != 0 || !strings.HasPrefix(text, "PASS") {
		t.Errorf("%d %s", code, text)
	}
	if code, text := lint("int* p = (int*)0x00491488;\n"); code != 1 || !strings.Contains(text, "src/a.cpp line 1: a fixed address") {
		t.Errorf("%d %s", code, text)
	}
	var out, errs bytes.Buffer
	if code := Main([]string{"lint", root}, &out, &errs); code != 3 {
		t.Errorf("no --addresses: %d %s", code, errs.String())
	}
}
