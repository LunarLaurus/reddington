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

// An object's call and global are still zeroes for the linker; they must compare equal to the program's addresses.
func TestSimilarRanksTheFunctionsOfAnObjectGivenAsALibrary(t *testing.T) {
	dir := t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x20)
	copy(code, []byte{0x8b, 0x41, 0x08, 0x83, 0xc0, 0x02, 0xc3})
	rows := "address,end,size,kind\n0x00401000,0x00401007,7,program\n"
	obj := x86fixture.OMF([]x86fixture.Func{
		{Name: "far_one", Code: []byte{0x33, 0xc0, 0xc3}},
		{Name: "near_one", Code: []byte{0x8b, 0x41, 0x08, 0x83, 0xc0, 0x01, 0xc3}},
	})
	if os.WriteFile(filepath.Join(dir, "T.EXE"), x86fixture.PE(0x400000, code), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(rows), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "D.OBJ"), obj, 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	out := filepath.Join(dir, "similar.csv")
	args := []string{"similar", "--target", filepath.Join(dir, "T.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--out", out, "--keep", "1", "--lib", filepath.Join(dir, "D.OBJ")}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "0.667") || !strings.Contains(string(got), "D.OBJ:near_one") {
		t.Errorf("similar.csv =\n%s", got)
	}
}
