package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

// A function that is a jump through an import slot is written as an assembly source, and the list names it without
// flags: it is built by the assembler's own switches.
func TestAsmWritesAListOfTheFunctionsItFound(t *testing.T) {
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x20)
	copy(code[0x00:], []byte{0xff, 0x25, 0x10, 0x10, 0x40, 0x00}) // 0x401000: jmp dword ptr [0x401010]
	for name, text := range map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401000,0x00401006,6,program\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	args := []string{"asm", "--target", "T.EXE", "--table", "functions.csv", "--out", "out"}
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	list, err := os.ReadFile(filepath.Join("out", "functions.toml"))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "asm", string(list), tomlRow(`name = "asm_00401000"`, `symbol = "fn_00401000"`, `source = "src/asm_00401000.asm"`,
		`address = "0x00401000"`, `size = 6`))
}
