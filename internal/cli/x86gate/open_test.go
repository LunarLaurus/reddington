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

// openFixture writes a project of synthetic files and returns its folder: a start table, a record, a matched list and a
// source with a MATCH header.
func openFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"tables/functions.csv": "address,end,size,kind,name\n" +
			"0x00401000,0x00401010,16,program,fn_00401000\n" +
			"0x00401010,0x00401030,32,rtl,fn_00401010\n" +
			"0x00401030,0x00401060,48,program,fn_00401030\n" +
			"0x00401060,0x00401080,32,program,fn_00401060\n" +
			"0x00401080,0x004010a0,32,program,fn_00401080\n",
		".reddington/scaffold.toml": "prefix = 'ab'\ncode_end = '0x4010A0'\ncompiler = 'msvc-5.0-sp3'\n",
		".reddington/functions.toml": "[[function]]\nname = \"ab_00401060\"\nsource = \"src/ab_00401060.cpp\"\n" +
			"address = \"0x00401060\"\nsize = 8\nflags = \"/O2\"\n",
		"src/ab_00401080.cpp": "// 0x00401080 MATCH flags=/O2 size=8\nint f();\n",
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openArgs(dir string, extra ...string) []string {
	return append([]string{"open", "--table", filepath.Join(dir, "tables", "functions.csv"),
		"--record", filepath.Join(dir, ".reddington", "scaffold.toml"),
		"--matched", filepath.Join(dir, ".reddington", "functions.toml"), "--src", filepath.Join(dir, "src"),
		"--out", filepath.Join(dir, ".reddington", "open.toml")}, extra...)
}

func TestOpenWritesTheListFromTheTableTheRecordAndTheMatchedFiles(t *testing.T) {
	dir := openFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(openArgs(dir), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "wrote") || !strings.Contains(stdout.String(), "2 open functions") {
		t.Errorf("stdout: %q", stdout.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".reddington", "open.toml"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := gate.ParseFunctions(raw)
	if err != nil {
		t.Fatal(err)
	}
	// 0x401000 ends at the rtl start (16 bytes); 0x401030 ends at the next start (48). 0x401060 and 0x401080 are matched.
	if len(list) != 2 || list[0].Name != "ab_00401030" || list[0].Gap != 48 || list[1].Name != "ab_00401000" || list[1].Gap != 16 {
		t.Errorf("list = %+v", list)
	}
}

func TestOpenCheckPassesOnCurrentAndFailsNamingTheFirstDifference(t *testing.T) {
	dir := openFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(openArgs(dir), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("write: exit %d: %s", c, stderr.String())
	}
	stdout.Reset()
	if c := run(openArgs(dir, "--check"), &stdout, &stderr, gate.ExecRunner{}); c != 0 || !strings.Contains(stdout.String(), "is current") {
		t.Fatalf("check on a current list: exit %d, %q", c, stdout.String())
	}
	path := filepath.Join(dir, ".reddington", "open.toml")
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, bytes.Replace(raw, []byte("gap = 48"), []byte("gap = 47"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	c := run(openArgs(dir, "--check"), &stdout, &stderr, gate.ExecRunner{})
	if c != 1 || !strings.Contains(stdout.String(), "out of date") || !strings.Contains(stdout.String(), "gap = 47") ||
		!strings.Contains(stdout.String(), "gap = 48") {
		t.Errorf("check on a drifted list: exit %d, %q", c, stdout.String())
	}
	if after, _ := os.ReadFile(path); !bytes.Contains(after, []byte("gap = 47")) {
		t.Errorf("--check changed the file")
	}
}

func TestOpenCheckFailsWhenTheListIsMissing(t *testing.T) {
	dir := openFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(openArgs(dir, "--check"), &stdout, &stderr, gate.ExecRunner{}); c != 1 || !strings.Contains(stdout.String(), "missing") {
		t.Errorf("exit %d, %q", c, stdout.String())
	}
}

func TestOpenFlagsOverrideTheRecord(t *testing.T) {
	dir := openFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(openArgs(dir, "--prefix", "zz", "--end", "0x401060"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".reddington", "open.toml"))
	if !strings.Contains(string(raw), "zz_00401030") || strings.Contains(string(raw), "ab_") {
		t.Errorf("prefix flag ignored:\n%s", raw)
	}
}

func TestOpenReadsAPlainStartListWithoutATable(t *testing.T) {
	dir := t.TempDir()
	starts := filepath.Join(dir, "starts.txt")
	if err := os.WriteFile(starts, []byte("# starts\n0x00401000\n0x00401020\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "open.toml")
	var stdout, stderr bytes.Buffer
	args := []string{"open", "--ghidra", starts, "--prefix", "ab", "--end", "0x401030", "--out", out,
		"--record", filepath.Join(dir, "none.toml")}
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	raw, _ := os.ReadFile(out)
	if !strings.Contains(string(raw), "ab_00401000") || !strings.Contains(string(raw), "gap = 16\n") {
		t.Errorf("list:\n%s", raw)
	}
}

func TestOpenNeedsAStartSourceAndAPrefix(t *testing.T) {
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{
		{"open", "--prefix", "ab", "--end", "0x401030", "--record", filepath.Join(t.TempDir(), "none.toml")},
		{"open", "--ghidra", "starts.txt", "--table", "t.csv", "--prefix", "ab", "--end", "0x401030"},
		{"open", "--ghidra", "starts.txt", "--end", "0x401030", "--record", filepath.Join(t.TempDir(), "none.toml")},
	} {
		stderr.Reset()
		if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 3 || !strings.HasPrefix(stderr.String(), "ERROR open") {
			t.Errorf("%v: exit %d, %q", args, c, stderr.String())
		}
	}
}

func leU32(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

// --find-parents reads the target, finds the functions that are exception unwind funclets of another function, keeps them in
// the list with their gaps and marks them as matched with that parent: nothing is left out, so no count changes.
func TestOpenFindParentsMarksFuncletsAndLeavesTheCountsAlone(t *testing.T) {
	dir := t.TempDir()
	text := bytes.Repeat([]byte{0xcc}, 0x40)
	copy(text[0x00:], append(append([]byte{0x68}, leU32(0x401014)...), 0xc3))                                 // 0x401000: push handler; ret
	copy(text[0x10:], []byte{0x59, 0xc3})                                                                     // 0x401010: an unwind funclet
	copy(text[0x14:], append(append([]byte{0xb8}, leU32(0x402000)...), append([]byte{0xe9}, leU32(0)...)...)) // the handler
	copy(text[0x30:], []byte{0x33, 0xc0, 0xc3})                                                               // 0x401030: a plain function
	data := make([]byte, 0x80)
	copy(data[0x00:], bytes.Join([][]byte{leU32(0x19930520), leU32(1), leU32(0x402020)}, nil))
	copy(data[0x20:], bytes.Join([][]byte{leU32(0xffffffff), leU32(0x401010)}, nil))
	exe := filepath.Join(dir, "T.EXE")
	if err := os.WriteFile(exe, x86fixture.PEWithData(0x400000, text, data), 0o600); err != nil {
		t.Fatal(err)
	}
	table := filepath.Join(dir, "functions.csv")
	rows := "address,end,size,kind,name\n0x00401000,0x00401006,6,program,a\n0x00401010,0x00401012,2,program,b\n" +
		"0x00401030,0x00401033,3,program,c\n"
	if err := os.WriteFile(table, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "open.toml")
	args := func(extra ...string) []string {
		return append([]string{"open", "--table", table, "--target", exe, "--prefix", "ab", "--end", "0x401040", "--out", out,
			"--record", filepath.Join(dir, "none.toml"), "--candidates", filepath.Join(dir, "none.csv")}, extra...)
	}
	var stdout, stderr bytes.Buffer
	if c := run(args(), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("without the option: exit %d: %s", c, stderr.String())
	}
	plain, _ := os.ReadFile(out)
	if c := run(args("--find-parents"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	marked, _ := os.ReadFile(out)
	before, err := gate.ParseFunctions(plain)
	if err != nil {
		t.Fatal(err)
	}
	after, err := gate.ParseFunctions(marked)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 3 || len(after) != 3 {
		t.Fatalf("%d entries before, %d after: want 3 and 3", len(before), len(after))
	}
	for i := range after {
		if after[i].Name != before[i].Name || after[i].Gap != before[i].Gap {
			t.Errorf("entry %d changed: %+v then %+v", i, before[i], after[i])
		}
		wantLease := ""
		if after[i].Name == "ab_00401010" {
			wantLease = "with-parent"
		}
		if after[i].Lease != wantLease || (wantLease != "" && after[i].Parent != "ab_00401000") {
			t.Errorf("%s: lease %q parent %q", after[i].Name, after[i].Lease, after[i].Parent)
		}
	}
	stderr.Reset()
	if c := run([]string{"open", "--table", table, "--prefix", "ab", "--end", "0x401040", "--find-parents"}, &stdout, &stderr,
		gate.ExecRunner{}); c != 3 || !strings.Contains(stderr.String(), "--target") {
		t.Errorf("without a target: exit %d, %q", c, stderr.String())
	}
}
