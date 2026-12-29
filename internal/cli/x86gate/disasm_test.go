package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestDisasmShowsOneFunctionInTheSharedLayout(t *testing.T) {
	// push ebp; mov ebp, esp; call the next instruction; pop ebp; ret
	code := []byte{0x55, 0x8b, 0xec, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xc3}
	exe := filepath.Join(t.TempDir(), "x.exe")
	if err := os.WriteFile(exe, x86fixture.PE(0x400000, code), 0o600); err != nil {
		t.Fatal(err)
	}
	const start = "0x00401000"
	var stdout, stderr bytes.Buffer
	if c := run([]string{"disasm", start, "10", exe}, &stdout, &stderr, nil); c != 0 {
		t.Fatalf("exit %d, %s", c, stderr.String())
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != 5 || lines[0] != start+"  55                       push ebp" ||
		!strings.Contains(lines[1], "mov ebp, esp") || !strings.Contains(lines[2], "call 0x") ||
		!strings.HasSuffix(lines[4], " ret") {
		t.Errorf("\n%s", stdout.String())
	}
	for _, args := range [][]string{{"disasm"}, {"disasm", "zz", "1", exe}, {"disasm", start, "0", exe}} {
		if c := run(args, &stdout, &stderr, nil); c != 3 {
			t.Errorf("%v: exit %d", args, c)
		}
	}
	if c := run([]string{"disasm", "0x00000010", "4", exe}, &stdout, &stderr, nil); c != 1 {
		t.Errorf("an address outside the image: exit %d", c)
	}
}
