package x86gate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// tree16 writes the files under a fresh folder and works from there.
func tree16(t *testing.T, files map[string][]byte) {
	t.Helper()
	t.Chdir(t.TempDir())
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// entry16 is a function list's entry for a function whose source is under src.
func entry16(name, address, size string) string {
	return "[[function]]\nname = \"" + name + "\"\nsymbol = \"_" + name + "\"\nsource = \"src/" + name + ".c\"\naddress = \"" +
		address + "\"\nsize = " + size + "\nflags = \"/Ox\"\n\n"
}

// The headers name no size, as a kept source's and an adopted draft's do not.
func TestSimilarRunsAndGraftsASixteenBitProgram(t *testing.T) {
	code := []byte{
		0xa1, 0x10, 0x00, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0xcb, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
		0xa1, 0x10, 0x00, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x48, 0xcb,
	}
	exe := fx.NE([]fx.NESegment{{Code: true, Data: code}, {Data: make([]byte, 0x40)}}, nil, nil, nil)
	exe[0x40+0x0e] = 2 // the automatic data segment
	tree16(t, map[string][]byte{
		"G.EXE": exe,
		"G.SYM": fx.MapSym([]fx.SymSegment{
			{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_ReadRed": 0, "_NextBlack": 0x10}},
			{Number: 2, Name: "_DATA", Symbols: map[string]uint16{"_red": 0x10, "_black": 0x20}},
		}),
		"src/ReadRed.c":   []byte("// 1:0000 MATCH flags=/Ox\nextern int red;\nint __far ReadRed(void)\n{\n\treturn red + 3;\n}\n"),
		"src/NextBlack.c": []byte("// 1:0010 OPEN flags=/Ox\nint __far NextBlack(void)\n{\n}\n"),
		"f.toml":          []byte(entry16("ReadRed", "1:0000", "10") + entry16("NextBlack", "1:0010", "11")),
	})
	var stdout, stderr bytes.Buffer
	c := run([]string{"similar", "--target", "G.EXE", "--symbols", "G.SYM", "--functions", "f.toml", "--out", "runs.csv",
		"--runs", "3", "--graft", "grafts"}, &stdout, &stderr, gate.ExecRunner{})
	if c != 0 || !strings.Contains(stdout.String(), "for 1 open functions among 2") {
		t.Fatalf("exit %d, %q %q", c, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile(filepath.Join("grafts", "NextBlack.c"))
	if err != nil || !strings.HasPrefix(string(got), "// 1:0010 OPEN flags=/Ox size=11\n") ||
		!strings.Contains(string(got), "NextBlack(void)") || !strings.Contains(string(got), "return red + 3;") {
		t.Errorf("graft: %v %q\n%q", err, stdout.String(), got)
	}
}

// An adopted draft reaches the project's sources only through keep, and says MATCH only where the gate said SAME.
func TestSweepTakesTheDraftsAdoptWroteForASixteenBitProgram(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	for name, c := range map[string]struct {
		compiled []byte
		header   string
	}{
		"the gate says SAME":      {right, "// 1:0000 MATCH "},
		"the gate says DIFFERENT": {[]byte{0xb8, 0x07, 0x00, 0xcb}, "// 1:0000 OPEN "},
	} {
		t.Run(name, func(t *testing.T) {
			tree16(t, map[string][]byte{
				"G.EXE":           fx.NE([]fx.NESegment{{Code: true, Data: right}}, nil, nil, nil),
				"G.SYM":           fx.MapSym([]fx.SymSegment{{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_F": 0}}}),
				"c/F.c":           []byte("// 1:0000\n\nvoid __cdecl16far F(void)\n\n{\n}\n"),
				"src/keep":        nil,
				"f.toml":          []byte(entry16("F", "1:0000", "4")),
				"c7/toolset/keep": nil,
			})
			compiler := respeller{right: c.compiled, wrong: c.compiled}
			var stdout, stderr bytes.Buffer
			code := run([]string{"adopt", "--target", "G.EXE", "--symbols", "G.SYM", "--from", "c", "--flags", "/Ox",
				"--source-dir", "src", "--out", "drafts"}, &stdout, &stderr, compiler)
			draft, err := os.ReadFile(filepath.Join("drafts", "F.c"))
			if code != 0 || err != nil || !strings.HasPrefix(string(draft), "// 1:0000 OPEN flags=/Ox\n") {
				t.Fatalf("adopt: exit %d, %q %v %q", code, stderr.String(), err, draft)
			}
			if _, err := os.Stat("src/F.c"); err == nil {
				t.Fatal("adopt wrote into the project's sources")
			}
			code = run([]string{"sweep", "--target", "G.EXE", "--symbols", "G.SYM", "--functions", "f.toml", "--compiler",
				"msc-7.0", "--compiler-dir", "c7", "--drafts", "drafts", "--out", "work/run", "--tries", "3", "--shake", "0"},
				&stdout, &stderr, compiler)
			if code != 0 {
				t.Fatalf("sweep: exit %d, %q %q", code, stdout.String(), stderr.String())
			}
			kept, err := os.ReadFile("src/F.c")
			if c.header == "// 1:0000 MATCH " && (err != nil || !strings.HasPrefix(string(kept), c.header)) {
				t.Errorf("the match was not kept: %v %q %q", err, kept, stdout.String())
			}
			if c.header != "// 1:0000 MATCH " && err == nil && !strings.HasPrefix(string(kept), c.header) {
				t.Errorf("kept as something the gate did not say: %q", kept)
			}
		})
	}
}

// onlyReturn is a compiler that makes the target's code only of a source that returns.
type onlyReturn struct{ right, wrong []byte }

func (o onlyReturn) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := fx.Preprocess("", name, args); done {
		return out, nil
	}
	code := o.wrong
	for _, a := range args {
		if strings.HasSuffix(a, ".c") {
			text, err := os.ReadFile(a)
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(text), "return;") {
				code = o.right
			}
		}
	}
	return respeller{right: code, wrong: code}.Run(ctx, name, args)
}

func (o onlyReturn) RunEnv(ctx context.Context, name string, args, _ []string) ([]byte, error) {
	return o.Run(ctx, name, args)
}

func TestSearchTakesAFurtherDraftFromAFolder(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	tree16(t, map[string][]byte{
		"G.EXE":           fx.NE([]fx.NESegment{{Code: true, Data: right}}, nil, nil, nil),
		"src/F.c":         []byte("void __far F(void)\n{\n}\n"),
		"more/F.c":        []byte("void __far F(void)\n{\n\treturn;\n}\n"),
		"f.toml":          []byte(entry16("F", "1:0000", "4")),
		"c7/toolset/keep": nil,
	})
	var stdout, stderr bytes.Buffer
	c := run([]string{"search", "--target", "G.EXE", "--functions", "f.toml", "--compiler", "msc-7.0", "--compiler-dir",
		"c7", "--out", "found", "--tries", "1", "--shake", "0", "--draft-dir", "more"},
		&stdout, &stderr, onlyReturn{right: right, wrong: []byte{0xb8, 0x07, 0x00, 0xcb}})
	got, err := os.ReadFile(filepath.Join("found", "accepted", "F.c"))
	if c != 0 || err != nil || !strings.Contains(string(got), "return;") {
		t.Errorf("exit %d, %q %q %v\n%q", c, stdout.String(), stderr.String(), err, got)
	}
}
