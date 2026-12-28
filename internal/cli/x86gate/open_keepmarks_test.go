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

// parentsProject writes a table and a program in which 0x401010 is an unwind funclet of 0x401000, and returns the args that
// write the open list.
func parentsProject(t *testing.T) (dir, out string, args func(extra ...string) []string) {
	t.Helper()
	dir = t.TempDir()
	text := bytes.Repeat([]byte{0xcc}, 0x40)
	copy(text[0x00:], append(append([]byte{0x68}, leU32(0x401014)...), 0xc3))
	copy(text[0x10:], []byte{0x59, 0xc3})
	copy(text[0x14:], append(append([]byte{0xb8}, leU32(0x402000)...), append([]byte{0xe9}, leU32(0)...)...))
	copy(text[0x30:], []byte{0x33, 0xc0, 0xc3})
	data := make([]byte, 0x80)
	copy(data[0x00:], bytes.Join([][]byte{leU32(0x19930520), leU32(1), leU32(0x402020)}, nil))
	copy(data[0x20:], bytes.Join([][]byte{leU32(0xffffffff), leU32(0x401010)}, nil))
	exe := filepath.Join(dir, "T.EXE")
	table := filepath.Join(dir, "functions.csv")
	rows := "address,end,size,kind,name\n0x00401000,0x00401006,6,program,a\n0x00401010,0x00401012,2,program,b\n" +
		"0x00401030,0x00401033,3,program,c\n"
	for path, body := range map[string][]byte{exe: x86fixture.PEWithData(0x400000, text, data), table: []byte(rows)} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out = filepath.Join(dir, "open.toml")
	base := func(extra ...string) []string {
		return append([]string{"open", "--table", table, "--prefix", "ab", "--end", "0x401040", "--out", out,
			"--record", filepath.Join(dir, "none.toml"), "--candidates", filepath.Join(dir, "none.csv")}, extra...)
	}
	return dir, out, func(extra ...string) []string {
		return base(append([]string{"--target", exe}, extra...)...)
	}
}

// A CI without the program cannot find the parents, but it can check a marked list: --keep-marks takes the marks from the file
// on disk, regenerates the rest from the table, and so passes when the file is current and fails, naming the line, when it is
// not.
func TestOpenKeepMarksChecksAMarkedListWithoutTheProgram(t *testing.T) {
	_, out, args := parentsProject(t)
	noTarget := func(extra ...string) []string { // the same arguments without --target
		a := args(extra...)
		for i, s := range a {
			if s == "--target" {
				return append(append([]string{}, a[:i]...), a[i+2:]...)
			}
		}
		return a
	}
	var stdout, stderr bytes.Buffer
	if c := run(args("--find-parents"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("write: exit %d: %s", c, stderr.String())
	}
	marked, _ := os.ReadFile(out)
	if !strings.Contains(string(marked), `lease = "with-parent"`) {
		t.Fatalf("no mark was written:\n%s", marked)
	}
	stdout.Reset()
	if c := run(noTarget("--check", "--keep-marks"), &stdout, &stderr, gate.ExecRunner{}); c != 0 || !strings.Contains(stdout.String(), "PASS") {
		t.Fatalf("check of a current marked list: exit %d, %q, %q", c, stdout.String(), stderr.String())
	}
	// Written again with the marks kept, the file is the same.
	if c := run(noTarget("--keep-marks"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("rewrite: exit %d: %s", c, stderr.String())
	}
	if again, _ := os.ReadFile(out); !bytes.Equal(again, marked) {
		t.Errorf("a rewrite with the marks kept changed the file:\n%s", again)
	}
	// Without --keep-marks the same check drops the marks and so reports the difference.
	stdout.Reset()
	if c := run(noTarget("--check"), &stdout, &stderr, gate.ExecRunner{}); c != 1 {
		t.Errorf("a check without --keep-marks: exit %d, %q", c, stdout.String())
	}
	// A gap that drifted is found.
	if err := os.WriteFile(out, bytes.Replace(marked, []byte("gap = 32"), []byte("gap = 33"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if c := run(noTarget("--check", "--keep-marks"), &stdout, &stderr, gate.ExecRunner{}); c != 1 || !strings.Contains(stdout.String(), "gap = 33") {
		t.Errorf("a drifted gap: exit %d, %q", c, stdout.String())
	}
}

func TestOpenKeepMarksRefusesAMarkThatIsNotAnOpenFunctionOrAParentThatIsNotAFunctionName(t *testing.T) {
	_, out, args := parentsProject(t)
	var stdout, stderr bytes.Buffer
	if c := run(args("--find-parents"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("write: exit %d: %s", c, stderr.String())
	}
	marked, _ := os.ReadFile(out)
	for name, bad := range map[string][]byte{
		"a mark on an address no longer open": bytes.Replace(marked, []byte("0x00401010"), []byte("0x00401020"), 1),
		"a parent in another naming":          bytes.Replace(marked, []byte(`parent = "ab_00401000"`), []byte(`parent = "zz_00401000"`), 1),
		"a parent that is no address":         bytes.Replace(marked, []byte(`parent = "ab_00401000"`), []byte(`parent = "ab_parent"`), 1),
	} {
		if err := os.WriteFile(out, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		stderr.Reset()
		a := []string{"open", "--table", filepath.Join(filepath.Dir(out), "functions.csv"), "--prefix", "ab", "--end", "0x401040", "--out", out,
			"--record", filepath.Join(filepath.Dir(out), "none.toml"), "--check", "--keep-marks"}
		if c := run(a, &stdout, &stderr, gate.ExecRunner{}); c != 3 || !strings.Contains(stderr.String(), "mark") {
			t.Errorf("%s: exit %d, %q", name, c, stderr.String())
		}
	}
	// The two ways of marking exclude each other.
	stderr.Reset()
	if c := run(args("--find-parents", "--keep-marks"), &stdout, &stderr, gate.ExecRunner{}); c != 3 {
		t.Errorf("both options: exit %d, %q", c, stderr.String())
	}
}
