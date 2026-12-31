package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/gate"
	fx "reddington/internal/adapters/x86/x86fixture"
)

func TestBasedonOfASixteenBitProgramWritesTheClosestSourceRenamed(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// The second function does one thing more than the first and reads another global.
	code := []byte{
		0xa1, 0x10, 0x00, 0xcb, 0x90, 0x90, 0x90, 0x90,
		0xa1, 0x20, 0x00, 0x40, 0xcb, 0x90, 0x90, 0x90,
	}
	files := map[string][]byte{
		"G.EXE": fx.NE([]fx.NESegment{{Code: true, Data: code}, {Data: make([]byte, 0x40)}}, nil, nil, nil),
		"G.SYM": fx.MapSym([]fx.SymSegment{
			{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_ReadRed": 0, "_NextBlack": 8}},
			{Number: 2, Name: "_DATA", Symbols: map[string]uint16{"_red": 0x10, "_black": 0x20}},
		}),
		"src/ReadRed.c": []byte("// 1:0000 MATCH flags=/Ox size=4\nextern int red;\nint __far ReadRed(void)\n{\n\treturn red;\n}\n"),
		"f.toml":        []byte("[[function]]\nname = \"ReadRed\"\nsymbol = \"_ReadRed\"\nsource = \"src/ReadRed.c\"\naddress = \"1:0000\"\nsize = 4\nflags = \"/Ox\"\n"),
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
	c := run([]string{"basedon", "--target", "G.EXE", "--symbols", "G.SYM", "--functions", "f.toml", "--out", "found", "--min-score", "50"},
		&stdout, &stderr, gate.ExecRunner{})
	got, err := os.ReadFile(filepath.Join(dir, "found", "NextBlack.c"))
	want := "// 1:0008 OPEN flags=/Ox size=5\nextern int black;\nint __far NextBlack(void)\n{\n\treturn black;\n}\n"
	if c != 0 || err != nil || string(got) != want {
		t.Errorf("exit %d, %q %q %v\n%q", c, stdout.String(), stderr.String(), err, got)
	}
}
