package mipsgate

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/mips/mipsfixture"
)

func TestRegressAndSingle(t *testing.T) {
	order := binary.LittleEndian
	code := mipsfixture.Words(order, 0x03e00008, 0)
	t.Chdir(t.TempDir())
	list := `[[function]]
name = "f"
source = "f.c"
address = "0x00100000"
size = 8
`
	for name, raw := range map[string][]byte{
		"f.c": []byte("void f(void) {}\n"), "cc": nil, "list.toml": []byte(list),
		"target": mipsfixture.Program(order, 0x00100000, code),
	} {
		if err := os.WriteFile(name, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	compiler := &mipsfixture.Compiler{Object: mipsfixture.Object(order, code,
		[]mipsfixture.Sym{{Name: "f", Text: true, Func: true, Size: 8}}, nil)}
	args := []string{"--target", "target", "--functions", "list.toml", "--compiler", "ee-gcc-2.9-991111",
		"--compiler-program", "cc", "--runner", "native"}

	var out, errOut bytes.Buffer
	if code := run(append([]string{"regress"}, args...), &out, &errOut, compiler); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "1 functions: 1 SAME, 0 DIFFERENT") {
		t.Fatalf("output %q", out.String())
	}
	out.Reset()
	if code := run(append(args, "--function", "f"), &out, &errOut, compiler); code != 0 || !strings.HasPrefix(out.String(), "SAME ") {
		t.Fatalf("exit %d: %q", code, out.String())
	}
	out.Reset()
	if code := run(args, &out, &errOut, compiler); code != 3 {
		t.Fatalf("no --function: exit %d", code)
	}
}
