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

// open16Fixture writes a 16-bit program with a 0x60-byte code segment and a data segment, its .SYM file (two functions of
// segment 1, a global of segment 2 and a function of segment 1 that the matched list holds), a scaffold record with no
// code_end, and a matched list. It returns the folder.
func open16Fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	prog := fx.NE([]fx.NESegment{{Code: true, Data: bytes.Repeat([]byte{0x90}, 0x60)}, {Data: []byte{0, 0}}}, nil, nil, nil)
	sym := fx.MapSym([]fx.SymSegment{
		{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_Done": 0x00, "_First": 0x10, "_Second": 0x40}},
		{Number: 2, Name: "_DATA", Symbols: map[string]uint16{"_counter": 0x00}},
	})
	files := map[string][]byte{
		"orig/G.EXE":                 prog,
		"orig/G.SYM":                 sym,
		".reddington/scaffold.toml":  []byte("prefix = 'sa'\ncompiler = 'msc-7.0'\n"),
		".reddington/functions.toml": []byte("[[function]]\nname = \"Done\"\nsource = \"src/g/Done.c\"\naddress = \"1:0000\"\nsize = 4\nflags = \"/Ox\"\n"),
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func open16Args(dir string, extra ...string) []string {
	return append([]string{"open", "--target", filepath.Join(dir, "orig", "G.EXE"),
		"--symbols", filepath.Join(dir, "orig", "G.SYM"), "--source-dir", "src/g",
		"--record", filepath.Join(dir, ".reddington", "scaffold.toml"),
		"--matched", filepath.Join(dir, ".reddington", "functions.toml"),
		"--out", filepath.Join(dir, ".reddington", "open.toml")}, extra...)
}

func TestOpenListsTheFunctionsOfASixteenBitProgramFromItsSymbols(t *testing.T) {
	dir := open16Fixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(open16Args(dir), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.Contains(stdout.String(), "2 open functions") {
		t.Errorf("stdout: %q", stdout.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".reddington", "open.toml"))
	if err != nil {
		t.Fatal(err)
	}
	first := "[[function]]\nname = \"First\"\nsource = \"src/g/First.c\"\naddress = \"1:0010\"\ngap = 48\nsymbol = \"_First\"\n"
	second := "[[function]]\nname = \"Second\"\nsource = \"src/g/Second.c\"\naddress = \"1:0040\"\ngap = 32\nsymbol = \"_Second\"\n"
	text := string(raw)
	if !strings.Contains(text, first) || !strings.Contains(text, second) || strings.Contains(text, "Done") ||
		strings.Contains(text, "counter") || strings.Index(text, "First") > strings.Index(text, "Second") {
		t.Errorf("open.toml =\n%s", text)
	}
	// The list is one the gate loads, and a second run finds it current.
	if _, err := gate.LoadFunctions(filepath.Join(dir, ".reddington", "open.toml"), ""); err != nil {
		t.Errorf("the gate does not load the list: %v", err)
	}
	stdout.Reset()
	if c := run(open16Args(dir, "--check"), &stdout, &stderr, gate.ExecRunner{}); c != 0 || !strings.Contains(stdout.String(), "PASS") {
		t.Errorf("--check: exit %d, %q", c, stdout.String())
	}
}

func TestOpenTakesSegmentedStartsFromATableAndNamesThemFromTheSymbols(t *testing.T) {
	dir := open16Fixture(t)
	table := "address,end,size,kind,name\n1:0000,1:0010,16,program,a\n1:0010,1:0040,48,program,b\n1:0040,1:0060,32,rtl,c\n"
	path := filepath.Join(dir, "functions.csv")
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run(open16Args(dir, "--table", path), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".reddington", "open.toml"))
	// 1:0000 is matched, 1:0040 is the library's, so only 1:0010 is open; it ends at the next start, 1:0040.
	if !strings.Contains(string(raw), "address = \"1:0010\"\ngap = 48\nsymbol = \"_First\"") || strings.Contains(string(raw), "Second") {
		t.Errorf("open.toml =\n%s", raw)
	}
}

func TestOpenNeedsTheProgramToBoundSegmentedGaps(t *testing.T) {
	dir := open16Fixture(t)
	args := []string{"open", "--ghidra", filepath.Join(dir, "starts.txt"), "--record", filepath.Join(dir, ".reddington", "scaffold.toml"),
		"--out", filepath.Join(dir, ".reddington", "open.toml")}
	if err := os.WriteFile(filepath.Join(dir, "starts.txt"), []byte("1:0010\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 3 || !strings.Contains(stderr.String(), "--target") {
		t.Fatalf("exit %d, %q", c, stderr.String())
	}
}

func TestOpenDraftedTakesTheHeadersSizeAndMarksABasedSource(t *testing.T) {
	dir := open16Fixture(t)
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "src", "g"), 0o750); err != nil {
		t.Fatal(err)
	}
	draft := "// 1:0040 MATCH flags=/Ox size=7\nextern int __based(__segname(\"X\")) x;\nvoid __far Second(void)\n{\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "src", "g", "Second.c"), []byte(draft), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run(open16Args(dir, "--drafted"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".reddington", "open.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if text := string(raw); !strings.Contains(text, "size = 7\n") || !strings.Contains(text, "based_externs = true\n") {
		t.Errorf("open.toml =\n%s", text)
	}
}

func TestOpenDraftedListsOnlyTheFunctionsThatHaveASource(t *testing.T) {
	dir := open16Fixture(t)
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "src", "g"), 0o750); err != nil {
		t.Fatal(err)
	}
	draft := "// 1:0040 OPEN flags=/Oxaz\nvoid __far Second(void)\n{\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "src", "g", "Second.c"), []byte(draft), 0o600); err != nil {
		t.Fatal(err)
	}
	// The function is one retf and then nop padding to the end of the segment.
	code := bytes.Repeat([]byte{0x90}, 0x60)
	code[0x40] = 0xcb
	prog := fx.NE([]fx.NESegment{{Code: true, Data: code}, {Data: []byte{0, 0}}}, nil, nil, nil)
	if err := os.WriteFile(filepath.Join(dir, "orig", "G.EXE"), prog, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run(open16Args(dir, "--drafted"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".reddington", "open.toml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "size = 1\n") || strings.Contains(text, "gap = ") {
		t.Errorf("open.toml lacks the size:\n%s", text)
	}
	if !strings.Contains(text, "name = \"Second\"") || !strings.Contains(text, "flags = \"/Oxaz\"") || strings.Contains(text, "First") {
		t.Errorf("open.toml =\n%s", text)
	}
}
