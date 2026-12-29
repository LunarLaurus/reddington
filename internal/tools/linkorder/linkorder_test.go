package linkorder

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestModulesAreOrderedByTheirLowestAddressAndUnplacedOnesComeLast(t *testing.T) {
	dir := t.TempDir()
	src, out := filepath.Join(dir, "src"), filepath.Join(dir, "link.order")
	write(t, filepath.Join(src, "b.cpp"), "// 0x00420000 OPEN\r\nint a();\r\n// 0x00410100 MATCH\r\nint b();\r\n")
	write(t, filepath.Join(src, "a.cpp"), "// 0x00430000 OPEN\nint c();\n")
	write(t, filepath.Join(src, "c.cpp"), "int none();\n  // 0x00400000 OPEN\n")
	write(t, filepath.Join(src, "notes.h"), "// 0x00400000 OPEN\n")
	var stdout, stderr bytes.Buffer
	if code := Run(src, out, false, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "3 modules") {
		t.Fatalf("code %d %s%s", code, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	row := func(name, note string) string { return name + strings.Repeat(" ", 56-len(name)) + " # " + note + "\n" }
	want := preamble + row("b.cpp", "0x00410100") + row("a.cpp", "0x00430000") + row("c.cpp", "no address")
	if string(got) != want {
		t.Errorf("got\n%s", got)
	}
	if code := Run(src, out, true, &stdout, &stderr); code != 0 {
		t.Errorf("a fresh file is out of date: %s", stderr.String())
	}
	write(t, filepath.Join(src, "a.cpp"), "// 0x00400000 OPEN\nint c();\n")
	stderr.Reset()
	if code := Run(src, out, true, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "out of date") {
		t.Errorf("code %d %s", code, stderr.String())
	}
}
