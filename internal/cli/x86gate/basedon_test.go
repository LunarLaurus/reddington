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

// The target differs from the matched function by one instruction and by the global it reads: the draft is the
// matched source with the target's address, size and global.
func TestBasedonWritesADraftFromTheNearestMatchedSource(t *testing.T) {
	dir := t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x40)
	copy(code[0x00:], []byte{0xa1, 0x30, 0x10, 0x40, 0x00, 0x83, 0xc0, 0x02, 0x83, 0xc0, 0x03, 0xc3})
	copy(code[0x10:], []byte{0xa1, 0x34, 0x10, 0x40, 0x00, 0x83, 0xc0, 0x02, 0x83, 0xc0, 0x03, 0x40, 0xc3})
	rows := "address,end,size,kind\n0x00401000,0x0040100c,12,program\n0x00401010,0x0040101d,13,program\n"
	list := "[[function]]\nname = \"m_00401000\"\nsource = \"src/m_00401000.c\"\naddress = \"0x00401000\"\nsize = 12\nflags = \"/O2\"\n"
	src := "// 0x00401000 MATCH flags=/O2 size=12\nextern int g_00401030;\nint m_00401000(void) { return g_00401030 + 5; }\n"
	if os.Mkdir(filepath.Join(dir, "src"), 0o700) != nil ||
		os.WriteFile(filepath.Join(dir, "src", "m_00401000.c"), []byte(src), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "T.EXE"), x86fixture.PE(0x400000, code), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(rows), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(list), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	out := filepath.Join(dir, "out")
	args := []string{"basedon", "--target", filepath.Join(dir, "T.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--functions", filepath.Join(dir, "functions.toml"), "--root", dir, "--out", out}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(out, "src", "m_00401010.c"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"0x00401010 OPEN flags=/O2 size=13", "g_00401034 + 5", "m_00401010("} {
		if !strings.Contains(string(got), want) {
			t.Errorf("draft lacks %q:\n%s", want, got)
		}
	}
	list2, _ := os.ReadFile(filepath.Join(out, "functions.toml"))
	// the donor names no symbol, so the row says so
	golden(t, "basedon", string(list2), symbolRow("m_00401010", "", "src/m_00401010.c", 0x401010, 13, "/O2"))
	fns, err := gate.LoadFunctions(filepath.Join(out, "functions.toml"), "")
	if err != nil || len(fns) != 1 || fns[0].Address != 0x401010 || fns[0].Size != 13 {
		t.Errorf("functions.toml: %v %+v", err, fns)
	}
}
