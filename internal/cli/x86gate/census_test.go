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

func TestCensusCountsTheUnmatchedFunctionsByShape(t *testing.T) {
	dir := t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x20)
	copy(code[0x00:], []byte{0x8b, 0x41, 0x08, 0xc3})       // 0x401000 leaf, matched
	copy(code[0x10:], []byte{0xe9, 0x00, 0x00, 0x00, 0x00}) // 0x401010 thunk
	copy(code[0x18:], []byte{0x8b, 0x41, 0x0c, 0xc3})       // 0x401018 leaf
	exe := filepath.Join(dir, "T.EXE")
	table := filepath.Join(dir, "functions.csv")
	list := filepath.Join(dir, "functions.toml")
	out := filepath.Join(dir, "census.csv")
	rows := "address,end,size,kind,name,name_from,detail,called_by,calls,imports,in_ghidra_list,found_by\n" +
		"0x00401000,0x00401004,4,program,fn_00401000,address,,0,,,yes,ghidra\n" +
		"0x00401010,0x00401015,5,program,fn_00401010,address,,0,,,yes,ghidra\n" +
		"0x00401018,0x0040101c,4,program,fn_00401018,address,,0,,,yes,ghidra\n"
	matched := "[[function]]\nname = \"f\"\nsource = \"src/f.cpp\"\naddress = \"0x00401000\"\nsize = 4\nflags = \"/O2\"\n"
	if os.WriteFile(exe, x86fixture.PE(0x400000, code), 0o600) != nil || os.WriteFile(table, []byte(rows), 0o600) != nil ||
		os.WriteFile(list, []byte(matched), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	var stdout, stderr bytes.Buffer
	args := []string{"census", "--target", exe, "--table", table, "--functions", list, "--out", out}
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "2 unmatched functions, 9 bytes (1 matched left out): leaf 1 (4 bytes),") ||
		!strings.Contains(stdout.String(), "thunk 1 (5 bytes)") {
		t.Errorf("summary: %q", stdout.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "address,size,shape\n0x00401010,5,thunk\n0x00401018,4,leaf\n"; string(got) != want {
		t.Errorf("census.csv =\n%s\nwant\n%s", got, want)
	}
}

func TestCensusNeedsTheTargetAndTheTable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if c := run([]string{"census", "--target", "T.EXE"}, &stdout, &stderr, gate.ExecRunner{}); c != 3 ||
		!strings.Contains(stderr.String(), "--table") {
		t.Fatalf("exit %d, %q", c, stderr.String())
	}
}
