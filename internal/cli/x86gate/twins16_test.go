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

func TestTwinsOfASixteenBitProgramRenameTheSymbols(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// Two functions that differ only in the global they read, then one that differs in a constant.
	code := []byte{
		0xa1, 0x10, 0x00, 0xcb, 0x90, 0x90, 0x90, 0x90,
		0xa1, 0x20, 0x00, 0xcb, 0x90, 0x90, 0x90, 0x90,
		0xb8, 0x20, 0x00, 0xcb, 0x90, 0x90, 0x90, 0x90,
		// add bx, offset of a table: an address that no operand says is one.
		0x81, 0xc3, 0x10, 0x10, 0xcb, 0x90, 0x90, 0x90,
		0x81, 0xc3, 0x20, 0x10, 0xcb, 0x90, 0x90, 0x90,
		0x9a, 0x00, 0x00, 0xff, 0xff, 0xcb, 0x90, 0x90,
		0x9a, 0x08, 0x00, 0xff, 0xff, 0xcb, 0x90, 0x90,
		// mov es, [cell]: each module keeps a selector of its own in the data segment, and no name says which.
		0x8e, 0x06, 0x30, 0x00, 0xcb, 0x90, 0x90, 0x90,
		0x8e, 0x06, 0x32, 0x00, 0xcb, 0x90, 0x90, 0x90,
	}
	files := map[string][]byte{
		"G.EXE": fx.NE([]fx.NESegment{{Code: true, Data: code, Relocs: []fx.NEReloc{
			{Source: 2, Sites: []uint16{43}, Target1: 1}, {Source: 2, Sites: []uint16{51}, Target1: 1},
		}}, {Data: ends(0x40, 0x30, 0x32), Relocs: []fx.NEReloc{
			{Source: 2, Sites: []uint16{0x30}, Target1: 2}, {Source: 2, Sites: []uint16{0x32}, Target1: 2},
		}}}, nil, nil, nil),
		"G.SYM": fx.MapSym([]fx.SymSegment{
			{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_ReadRed": 0, "_ReadBlack": 8, "_Other": 16, "_AddRed": 24, "_AddBlack": 32, "_CallRed": 40, "_CallBlack": 48, "_LoadRed": 56, "_LoadBlack": 64}},
			{Number: 2, Name: "_DATA", Symbols: map[string]uint16{"_red": 0x10, "_black": 0x20, "_reds": 0x1010, "_blacks": 0x1020}},
		}),
		"src/ReadRed.c": []byte("// 1:0000 MATCH flags=/Ox size=4\nextern int red;\nint __far ReadRed(void)\n{\n\treturn red;\n}\n"),
		"src/AddRed.c":  []byte("// 1:0018 MATCH flags=/Ox size=5\nextern char reds[];\nvoid __far AddRed(void)\n{\n}\n"),
		"src/CallRed.c": []byte("// 1:0028 MATCH flags=/Ox size=6\nvoid __far CallRed(void)\n{\n\tReadRed();\n}\n"),
		"src/LoadRed.c": []byte("// 1:0038 MATCH flags=/Ox size=5\nvoid __far LoadRed(void)\n{\n}\n"),
		"f.toml": []byte("[[function]]\nname = \"LoadRed\"\nsymbol = \"_LoadRed\"\nsource = \"src/LoadRed.c\"\naddress = \"1:0038\"\nsize = 5\nflags = \"/Ox\"\n\n" +
			"[[function]]\nname = \"CallRed\"\nsymbol = \"_CallRed\"\nsource = \"src/CallRed.c\"\naddress = \"1:0028\"\nsize = 6\nflags = \"/Ox\"\n\n" +
			"[[function]]\nname = \"AddRed\"\nsymbol = \"_AddRed\"\nsource = \"src/AddRed.c\"\naddress = \"1:0018\"\nsize = 5\nflags = \"/Ox\"\n\n" +
			"[[function]]\nname = \"ReadRed\"\nsymbol = \"_ReadRed\"\nsource = \"src/ReadRed.c\"\naddress = \"1:0000\"\nsize = 4\nflags = \"/Ox\"\n"),
	}
	files["G.EXE"][0x40+0x0e] = 2 // the automatic data segment
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	c := run([]string{"twins", "--target", "G.EXE", "--symbols", "G.SYM", "--functions", "f.toml", "--out", "found"},
		&stdout, &stderr, gate.ExecRunner{})
	if c != 0 || !strings.Contains(stdout.String(), "4 twins: 4 written, 0 refused") {
		t.Fatalf("exit %d, %q %q", c, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "found", "ReadBlack.c"))
	want := "// 1:0008 OPEN flags=/Ox size=4\nextern int black;\nint __far ReadBlack(void)\n{\n\treturn black;\n}\n"
	if err != nil || string(got) != want {
		t.Errorf("%v\n%q", err, got)
	}
	got, err = os.ReadFile(filepath.Join(dir, "found", "AddBlack.c"))
	if err != nil || !strings.Contains(string(got), "extern char blacks[];\nvoid __far AddBlack(void)") {
		t.Errorf("%v\n%q", err, got)
	}
	got, err = os.ReadFile(filepath.Join(dir, "found", "CallBlack.c"))
	if err != nil || !strings.Contains(string(got), "\tReadBlack();") {
		t.Errorf("%v\n%q", err, got)
	}
}

// ends is n zero bytes with the end of a relocation chain at each site.
func ends(n int, sites ...int) []byte {
	out := make([]byte, n)
	for _, at := range sites {
		out[at], out[at+1] = 0xff, 0xff
	}
	return out
}
