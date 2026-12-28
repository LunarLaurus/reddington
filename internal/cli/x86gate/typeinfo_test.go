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

func TestTypeinfoPrintsEachDescriptorAndWhatItsFieldsPointTo(t *testing.T) {
	dir := t.TempDir()
	code := make([]byte, 0x60)
	copy(code[0x00:], []byte{4, 0, 0, 0, 0x90, 0, 0x0c, 0, 0x20, 0x10, 0x40, 0})
	copy(code[0x0c:], "Thing *\x00")
	copy(code[0x20:], []byte{0x18, 0, 0, 0, 0x03, 0, 0x0c, 0, 0, 0, 0, 0})
	copy(code[0x2c:], "Thing\x00")
	exe := filepath.Join(dir, "T.EXE")
	if err := os.WriteFile(exe, x86fixture.PE(0x400000, code), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run([]string{"typeinfo", "--target", exe, "0x00401000"}, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	want := "0x00401000 size 4 mask 0x0090 name \"Thing *\" fields 0x00401020\n" +
		"  0x00401020 size 24 mask 0x0003 name \"Thing\" fields 0x00000000\n"
	if stdout.String() != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout.String(), want)
	}
	stdout.Reset()
	if c := run([]string{"typeinfo", "--target", exe, "0x00401004"}, &stdout, &stderr, gate.ExecRunner{}); c != 1 ||
		!strings.Contains(stdout.String(), "0x00401004: not a type descriptor") {
		t.Errorf("exit %d, stdout %q", c, stdout.String())
	}
}
