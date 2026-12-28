package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	fx "reddington/internal/adapters/x86/x86fixture"
)

func TestCensusReadsASixteenBitProgram(t *testing.T) {
	dir := t.TempDir()
	code1 := []byte{
		0x8b, 0x47, 0x08, 0xcb, // 1:0000 getter, matched
		0x9a, 0, 0, 0, 0, 0xcb, // 1:0004 one far call
		0xe9, 0x00, 0x00, // 1:000a thunk
	}
	exe := filepath.Join(dir, "G.EXE")
	table := filepath.Join(dir, "functions.csv")
	list := filepath.Join(dir, "functions.toml")
	out := filepath.Join(dir, "census.csv")
	rows := "address,end,size,kind,name\n" +
		"1:0000,1:0004,4,program,a\n" +
		"1:0004,1:000a,6,program,b\n" +
		"1:000a,1:000d,3,program,c\n"
	matched := "[[function]]\nname = \"a\"\nsource = \"src/a.c\"\naddress = \"1:0000\"\nsize = 4\nflags = \"/Ox\"\n"
	prog := fx.NE([]fx.NESegment{{Code: true, Data: code1}, {Data: []byte{0}}}, nil, nil, nil)
	if os.WriteFile(exe, prog, 0o600) != nil || os.WriteFile(table, []byte(rows), 0o600) != nil ||
		os.WriteFile(list, []byte(matched), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	var stdout, stderr bytes.Buffer
	args := []string{"census", "--target", exe, "--table", table, "--functions", list, "--out", out}
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "2 unmatched functions, 9 bytes (1 matched left out): ") ||
		!strings.Contains(stdout.String(), "one-call 1 (6 bytes)") || !strings.Contains(stdout.String(), "thunk 1 (3 bytes)") {
		t.Errorf("summary: %q", stdout.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "address,size,shape\n1:0004,6,one-call\n1:000a,3,thunk\n"; string(got) != want {
		t.Errorf("census.csv =\n%s\nwant\n%s", got, want)
	}
}

func TestCensusRefusesAFileThatIsNeitherKindOfProgram(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "X.EXE")
	table := filepath.Join(dir, "functions.csv")
	if os.WriteFile(exe, []byte("not a program at all"), 0o600) != nil ||
		os.WriteFile(table, []byte("address,size,kind\n1:0000,4,program\n"), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	var stdout, stderr bytes.Buffer
	if c := run([]string{"census", "--target", exe, "--table", table}, &stdout, &stderr, gate.ExecRunner{}); c != 3 {
		t.Fatalf("exit %d, want 3: %s", c, stderr.String())
	}
}
