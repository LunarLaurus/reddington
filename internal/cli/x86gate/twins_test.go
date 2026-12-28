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

// twinsFixture writes a program with a matched function at 0x401000 (call 0x401020; ret) and its unmatched twin at
// 0x401010 (call 0x401030; ret), the table, the function list and the matched source.
func twinsFixture(t *testing.T) (dir string, args []string) {
	t.Helper()
	dir = t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x40)
	copy(code[0x00:], []byte{0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3}) // 0x401000: call 0x401020
	copy(code[0x10:], []byte{0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3}) // 0x401010: call 0x401030
	rows := "address,end,size,kind,name,name_from,detail,called_by,calls,imports,in_ghidra_list,found_by\n" +
		"0x00401000,0x00401006,6,program,fn_00401000,address,,0,,,yes,ghidra\n" +
		"0x00401010,0x00401016,6,program,fn_00401010,address,,0,,,yes,ghidra\n"
	list := "[[function]]\nname = \"p_00401000\"\nsource = \"src/p_00401000.cpp\"\naddress = \"0x00401000\"\nsize = 6\n" +
		"flags = \"/O2\"\n"
	src := "// 0x00401000 MATCH flags=/O2 size=6\nvoid fn_00401020();\n\nvoid fn_00401000()\n{\n    fn_00401020();\n}\n"
	if os.MkdirAll(filepath.Join(dir, "src"), 0o750) != nil ||
		os.WriteFile(filepath.Join(dir, "T.EXE"), x86fixture.PE(0x400000, code), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(rows), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(list), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "src", "p_00401000.cpp"), []byte(src), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	return dir, []string{"twins", "--target", filepath.Join(dir, "T.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--functions", filepath.Join(dir, "functions.toml"), "--root", dir, "--out", filepath.Join(dir, "out")}
}

func TestTwinsWritesTheCandidateForAnUnmatchedTwin(t *testing.T) {
	dir, args := twinsFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 twins: 1 written, 0 refused") {
		t.Errorf("summary: %q", stdout.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "out", "p_00401010.cpp"))
	if err != nil {
		t.Fatal(err)
	}
	want := "// 0x00401010 MATCH flags=/O2 size=6\nvoid fn_00401030();\n\nvoid fn_00401010()\n{\n    fn_00401030();\n}\n"
	if string(got) != want {
		t.Errorf("candidate =\n%s\nwant\n%s", got, want)
	}
	report, err := os.ReadFile(filepath.Join(dir, "out", "twins.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "address,size,from,others,file,status\n0x00401010,6,0x00401000,,p_00401010.cpp,written\n"; string(report) != want {
		t.Errorf("twins.csv =\n%s\nwant\n%s", report, want)
	}
}

func TestTwinsWithMatchedProposesTheMatchedFunctionsToo(t *testing.T) {
	// The validation run: a matched function with a matched twin gets a candidate, so the gate can say whether the
	// generator would have found it.
	_, args := twinsFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(append(args, "--with-matched"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 twins: 1 written") {
		t.Errorf("summary: %q", stdout.String())
	}
}

func TestTwinsTakesTheNextTwinWhenASourceHoldsSeveralFunctions(t *testing.T) {
	// Three equal getters: 0x401000 is matched in a file with two functions, 0x401010 alone in its own file, and 0x401020
	// is unmatched. The candidate is made from the second, the one a header-for-header rewrite can use.
	dir := t.TempDir()
	code := bytes.Repeat([]byte{0x90}, 0x30)
	for _, at := range []int{0x00, 0x10, 0x20} {
		copy(code[at:], []byte{0x8b, 0x41, 0x08, 0xc3})
	}
	rows := "address,end,size,kind\n0x00401000,0x00401004,4,program\n0x00401010,0x00401014,4,program\n" +
		"0x00401020,0x00401024,4,program\n"
	list := "[[function]]\nname = \"a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 4\nflags = \"/O2\"\n\n" +
		"[[function]]\nname = \"b\"\nsource = \"src/p_00401010.cpp\"\naddress = \"0x00401010\"\nsize = 4\nflags = \"/O2\"\n"
	two := "// 0x00401000 MATCH flags=/O2 size=4\nint fn_00401000(S* s);\n// 0x00401030 MATCH flags=/O2 size=4\n"
	one := "// 0x00401010 MATCH flags=/O2 size=4\nstruct S { int a, b, c; int fn_00401010(); };\nint S::fn_00401010() { return c; }\n"
	if os.MkdirAll(filepath.Join(dir, "src"), 0o750) != nil ||
		os.WriteFile(filepath.Join(dir, "T.EXE"), x86fixture.PE(0x400000, code), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(rows), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(list), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "src", "a.cpp"), []byte(two), 0o600) != nil ||
		os.WriteFile(filepath.Join(dir, "src", "p_00401010.cpp"), []byte(one), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	args := []string{"twins", "--target", filepath.Join(dir, "T.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--functions", filepath.Join(dir, "functions.toml"), "--root", dir, "--out", filepath.Join(dir, "out")}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 twins: 1 written, 0 refused") {
		t.Errorf("summary: %q", stdout.String())
	}
	report, _ := os.ReadFile(filepath.Join(dir, "out", "twins.csv"))
	if !strings.Contains(string(report), "0x00401020,4,0x00401010,0x00401000,p_00401020.cpp,written") {
		t.Errorf("twins.csv =\n%s", report)
	}
}

func TestTwinsRefusesToWriteIntoAnExistingFile(t *testing.T) {
	dir, args := twinsFixture(t)
	if os.MkdirAll(filepath.Join(dir, "out"), 0o750) != nil ||
		os.WriteFile(filepath.Join(dir, "out", "p_00401010.cpp"), []byte("keep"), 0o600) != nil {
		t.Fatal("cannot write the fixture")
	}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "0 written, 1 refused") {
		t.Errorf("summary: %q", stdout.String())
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "out", "p_00401010.cpp")); string(got) != "keep" {
		t.Errorf("the existing file was overwritten: %q", got)
	}
}
