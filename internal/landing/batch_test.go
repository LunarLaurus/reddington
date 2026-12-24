package landing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// roundsDir writes a rounds output folder: accepted.csv, the sources under accepted/ and, when symbols is not empty,
// accepted-symbols.toml.
func roundsDir(t *testing.T, csv string, sources map[string]string, symbols string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "accepted"), 0o750); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "accepted.csv"), "address,size,kind,form,flags,file\n"+csv)
	for name, body := range sources {
		write(t, filepath.Join(dir, "accepted", name), body)
	}
	if symbols != "" {
		write(t, filepath.Join(dir, "accepted-symbols.toml"), symbols)
	}
	return dir
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	srcA = "// 0x00401000 MATCH flags=-3 size=6\nint fn_00401000() { return 1; }\n"
	srcB = "// 0x00401020 MATCH flags=-3 -O2 size=11\nint fn_00401020() { return 2; }\n"
)

func goodDir(t *testing.T) string {
	return roundsDir(t,
		"0x00401020,11,const,return 2,-3 -O2,demo_00401020.cpp\n0x00401000,6,get,\"p->f0, member\",-3,demo_00401000.cpp\n",
		map[string]string{"demo_00401000.cpp": srcA, "demo_00401020.cpp": srcB}, "")
}

func TestReadBatchReadsTheRowsInAddressOrder(t *testing.T) {
	b, err := ReadBatch(goodDir(t), "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if b.ReleaseTag != "v1.2.3" || len(b.Units) != 2 {
		t.Fatalf("batch = %+v", b)
	}
	first := b.Units[0]
	if first.File != "demo_00401000.cpp" || first.Functions[0].Address != 0x401000 || first.Functions[0].Size != 6 ||
		first.Functions[0].Flags != "-3" || first.Functions[0].Name != "demo_00401000" || string(first.Source) != srcA {
		t.Fatalf("first unit = %+v", first)
	}
	if b.Units[1].Functions[0].Flags != "-3 -O2" {
		t.Fatalf("second unit = %+v", b.Units[1])
	}
}

func TestAFileWithSeveralFunctionsIsOneUnit(t *testing.T) {
	dir := roundsDir(t,
		"0x00401000,6,startup,a,-3,demo_00401000.cpp\n0x00401400,12,startup,a (with it),-3,demo_00401000.cpp\n",
		map[string]string{"demo_00401000.cpp": srcA}, "")
	b, err := ReadBatch(dir, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Units) != 1 || len(b.Units[0].Functions) != 2 || b.Units[0].Count() != 2 {
		t.Fatalf("units = %+v", b.Units)
	}
	if got := b.Units[0].Functions[1].Name; got != "demo_00401400" {
		t.Fatalf("the name of the second function is %q", got)
	}
}

func TestReadBatchRefusesWhatItCannotTrust(t *testing.T) {
	cases := map[string]struct {
		csv     string
		sources map[string]string
		symbols string
		tag     string
	}{
		"a tag that is not a tag":     {"0x00401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1 2"},
		"no tag":                      {"0x00401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "", ""},
		"a path in the file column":   {"0x00401000,6,get,a,-3,../a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"a file with a separator":     {"0x00401000,6,get,a,-3,sub/a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"a file that is not source":   {"0x00401000,6,get,a,-3,a.exe\n", map[string]string{"a.exe": srcA}, "", "v1"},
		"a missing source":            {"0x00401000,6,get,a,-3,a.cpp\n", nil, "", "v1"},
		"a size the header denies":    {"0x00401000,7,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"flags the header denies":     {"0x00401000,6,get,a,-4,a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"an address the header lacks": {"0x00401004,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"an OPEN header": {"0x00401000,6,get,a,-3,a.cpp\n",
			map[string]string{"a.cpp": strings.Replace(srcA, "MATCH", "OPEN", 1)}, "", "v1"},
		"no header": {"0x00401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": "int fn_00401000() { return 1; }\n"}, "", "v1"},
		"inline assembly": {"0x00401000,6,get,a,-3,a.cpp\n",
			map[string]string{"a.cpp": srcA + "void f() { __asm { nop } }\n"}, "", "v1"},
		"a repeated address": {"0x00401000,6,get,a,-3,a.cpp\n0x00401000,6,get,a,-3,b.cpp\n",
			map[string]string{"a.cpp": srcA, "b.cpp": srcA}, "", "v1"},
		"a bad address":  {"401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"a zero size":    {"0x00401000,0,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "", "v1"},
		"no rows":        {"", nil, "", "v1"},
		"symbols to add": {"0x00401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, "[[symbol]]\nname = \"x\"\naddress = \"0x00401000\"\n", "v1"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadBatch(roundsDir(t, c.csv, c.sources, c.symbols), c.tag); err == nil {
				t.Fatal("the batch was accepted")
			}
		})
	}
}

func TestReadBatchRefusesALinkedSource(t *testing.T) {
	dir := roundsDir(t, "0x00401000,6,get,a,-3,a.cpp\n", nil, "")
	outside := filepath.Join(t.TempDir(), "x.cpp")
	write(t, outside, srcA)
	if err := os.Symlink(outside, filepath.Join(dir, "accepted", "a.cpp")); err != nil {
		t.Skip("no symlinks here: " + err.Error())
	}
	if _, err := ReadBatch(dir, "v1"); err == nil {
		t.Fatal("a linked source was read")
	}
}

func TestReadBatchIgnoresFilesTheTableDoesNotName(t *testing.T) {
	dir := goodDir(t)
	write(t, filepath.Join(dir, "accepted", "stray.cpp"), "int x;\n")
	b, err := ReadBatch(dir, "v1")
	if err != nil || len(b.Units) != 2 {
		t.Fatalf("%v %+v", err, b)
	}
}

func TestAFileNameTooLongForALedgerFunctionNameIsRefused(t *testing.T) {
	long := strings.Repeat("a", 60) + ".cpp"
	dir := roundsDir(t, "0x00401000,6,get,a,-3,"+long+"\n", map[string]string{long: srcA}, "")
	if _, err := ReadBatch(dir, "v1"); err == nil {
		t.Fatal("a 64 character file name was accepted")
	}
}
