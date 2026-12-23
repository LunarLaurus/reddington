package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

func seedsFixture(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x30)
	copy(code[0x00:], []byte{0x8b, 0x41, 0x08, 0xc3})       // 0x401000 matched
	copy(code[0x10:], []byte{0x8b, 0x41, 0x0c, 0xc3})       // 0x401010 a getter, unmatched
	copy(code[0x20:], []byte{0xe8, 0x00, 0x00, 0x00, 0x00}) // 0x401020 not a seed shape
	rows := "address,end,size,kind\n0x00401000,0x00401004,4,program\n0x00401010,0x00401014,4,program\n" +
		"0x00401020,0x00401025,5,program\n"
	list := "[[function]]\nname = \"tl_00401000\"\nsource = \"src/tl_00401000.cpp\"\naddress = \"0x00401000\"\nsize = 4\n" +
		"flags = \"/O1\"\n"
	if os.WriteFile(filepath.Join(dir, "T.EXE"), x86fixture.PE(0x400000, code), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(rows), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(list), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	return dir, []string{"seeds", "--target", filepath.Join(dir, "T.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--functions", filepath.Join(dir, "functions.toml"), "--out", filepath.Join(dir, "out")}
}

func TestSeedsWritesTheFirstCandidateForEachSeedShape(t *testing.T) {
	dir, args := seedsFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "round 0: 1 candidates of 1 seed functions (get 1, set 0, store 0, const 0)") {
		t.Errorf("summary: %q", stdout.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "out", "tl_00401010.cpp"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(got), "// 0x00401010 MATCH flags=/O1 size=4\n") || !strings.Contains(string(got), "return fc;") {
		t.Errorf("candidate:\n%s", got)
	}
	report, _ := os.ReadFile(filepath.Join(dir, "out", "seeds.csv"))
	if want := "address,size,kind,form,flags,file\n0x00401010,4,get,member int,/O1,tl_00401010.cpp\n"; string(report) != want {
		t.Errorf("seeds.csv =\n%s\nwant\n%s", report, want)
	}
}

func TestSeedsLaterRoundsTakeTheNextFormAndStopAtTheEnd(t *testing.T) {
	dir, args := seedsFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(append(args, "--round", "1", "--flags", "/O1", "--flags", "/O2"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, _ := os.ReadFile(filepath.Join(dir, "out", "tl_00401010.cpp"))
	if !strings.HasPrefix(string(got), "// 0x00401010 MATCH flags=/O2 size=4\n") {
		t.Errorf("round 1 is not the same form under the second switch set:\n%s", got)
	}
	stdout.Reset()
	if c := run(append(args[:len(args)-1], filepath.Join(dir, "late"), "--round", "99"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "round 99: 0 candidates") {
		t.Errorf("summary: %q", stdout.String())
	}
}
