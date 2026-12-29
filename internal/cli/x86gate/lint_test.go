package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
