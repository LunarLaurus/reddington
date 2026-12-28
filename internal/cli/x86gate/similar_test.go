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

func TestSimilarListsTheClosestMatchedFunctionsWithTheirSources(t *testing.T) {
	dir := t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x30)
	copy(code[0x00:], []byte{0x8b, 0x41, 0x08, 0x83, 0xc0, 0x02, 0xc3}) // 0x401000 matched, close
	copy(code[0x10:], []byte{0x33, 0xc0, 0xc3})                         // 0x401010 matched, far
	copy(code[0x20:], []byte{0x8b, 0x41, 0x08, 0x83, 0xc0, 0x01, 0xc3}) // 0x401020 unmatched
	rows := "address,end,size,kind\n0x00401000,0x00401007,7,program\n0x00401010,0x00401013,3,program\n" +
		"0x00401020,0x00401027,7,program\n"
	list := "[[function]]\nname = \"a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 7\nflags = \"/O2\"\n\n" +
		"[[function]]\nname = \"b\"\nsource = \"src/b.cpp\"\naddress = \"0x00401010\"\nsize = 3\nflags = \"/O2\"\n"
	if os.WriteFile(filepath.Join(dir, "T.EXE"), x86fixture.PE(0x400000, code), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(rows), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(list), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	out := filepath.Join(dir, "similar.csv")
	args := []string{"similar", "--target", filepath.Join(dir, "T.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--functions", filepath.Join(dir, "functions.toml"), "--out", out, "--keep", "2"}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 functions ranked against 2 matched") {
		t.Errorf("summary: %q", stdout.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "address,size,instructions,rank,neighbour,score,distance,run,source\n" +
		"0x00401020,7,3,1,0x00401000,0.667,1,1,src/a.cpp\n" +
		"0x00401020,7,3,2,0x00401010,0.333,2,1,src/b.cpp\n"
	if string(got) != want {
		t.Errorf("similar.csv =\n%s\nwant\n%s", got, want)
	}
}

func TestSimilarNeedsItsInputs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if c := run([]string{"similar", "--target", "T.EXE"}, &stdout, &stderr, gate.ExecRunner{}); c != 3 {
		t.Fatalf("exit %d", c)
	}
}
