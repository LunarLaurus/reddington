package x86gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// respeller stands for a compiler that makes the target's code of every spelling but the draft as written. With refuse
// set, the draft as written does not compile at all.
type respeller struct {
	right, wrong []byte
	refuse       bool
}

func (r respeller) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := fx.Preprocess("", name, args); done {
		return out, nil
	}
	var out, source string
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "/Fo"); ok {
			out = v
		}
		if strings.HasSuffix(a, ".c") {
			source = a
		}
	}
	text, err := os.ReadFile(source)
	if err != nil {
		return nil, err
	}
	code := r.right
	if strings.Contains(string(text), "a = 1;\n    b = 2;") {
		code = r.wrong
	}
	if first, second := strings.Index(string(text), "b = 2;"), strings.Index(string(text), "a = 1;"); r.refuse && first >= 0 && first < second {
		return []byte("F.c(5) : error C2059: syntax error"), errors.New("exit status 2")
	}
	obj := fx.OMF16(fx.Module16{Name: "F", Code: code})
	return nil, os.WriteFile(out, obj, 0o600)
}

func (r respeller) RunEnv(ctx context.Context, name string, args, _ []string) ([]byte, error) {
	return r.Run(ctx, name, args)
}

const draft16 = "void __far F(void)\n{\n\tint a, b;\n\n\ta = 1;\n    b = 2;\n}\n"

// search16Run searches one function of a 16-bit program whose code is program, in a fresh folder, and returns the exit
// code, standard output and the folder.
func search16Run(t *testing.T, source string, program []byte, r respeller, tries string, extra ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	files := map[string][]byte{
		"G.EXE":           fx.NE([]fx.NESegment{{Code: true, Data: program}}, nil, nil, nil),
		"F.c":             []byte(source),
		"f.toml":          []byte("[[function]]\nname = \"F\"\nsymbol = \"_F\"\nsource = \"F.c\"\naddress = \"1:0000\"\nsize = 4\nflags = \"/Ox\"\n"),
		"c7/toolset/keep": nil,
	}
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	args := append([]string{"search", "--target", "G.EXE", "--functions", "f.toml", "--compiler", "msc-7.0", "--compiler-dir",
		"c7", "--out", "found", "--tries", tries}, extra...)
	c := run(args, &stdout, &stderr, r)
	return c, stdout.String() + stderr.String(), dir
}

// A shard searches the functions whose place in the list is its part, and no others.
func TestSearchOfAShardSkipsTheOtherPartsFunctions(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	c, out, _ := search16Run(t, draft16, right, respeller{right: right, wrong: right}, "3", "--shard", "1/2")
	if c != 0 || !strings.Contains(out, "0 functions searched") {
		t.Fatalf("part 1 of 2: exit %d, %q", c, out)
	}
	c, out, _ = search16Run(t, draft16, right, respeller{right: right, wrong: right}, "3", "--shard", "0/2")
	if c != 0 || !strings.Contains(out, "1 functions searched") {
		t.Fatalf("part 0 of 2: exit %d, %q", c, out)
	}
}

func TestNear16WeighsTheFieldsOfTheGateDistanceInOrder(t *testing.T) {
	if got := (near16{}).Distance(); got != 0 {
		t.Errorf("no distance: %v", got)
	}
	d := gate.Distance{Order: 1, Size: 1, Slots: 1, RegsLocal: 1, RegsEval: 1, Bytes: 10}
	if got := (near16{gate.Verdict{Distance: &d}}).Distance(); got != 135 {
		t.Errorf("weighted distance %v, want 135", got)
	}
	if !(near16{gate.Verdict{Same: true}}).Same() || (near16{}).Same() {
		t.Error("Same does not follow the verdict")
	}
	if (near16{}).Wrong() != nil {
		t.Error("a 16-bit verdict says where it differs")
	}
}

// A program no spelling matches is reported open, with its nearest spelling written under nearest.
func TestSearchLeavesASixteenBitFunctionOpenWhenNothingMatches(t *testing.T) {
	code := []byte{0xb8, 0x02, 0x00, 0xcb}
	c, out, dir := search16Run(t, draft16, []byte{0xb8, 0x07, 0x00, 0xcb}, respeller{right: code, wrong: code}, "3")
	if c != 0 || !strings.Contains(out, "0 SAME, 1 still open") || !strings.Contains(out, "DIFFERENT") {
		t.Fatalf("exit %d, %q", c, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "found", "nearest", "F.c"))
	if err != nil || !strings.HasPrefix(string(got), "// 1:0000 OPEN flags=/Ox size=4\n") {
		t.Errorf("nearest source: %v\n%s", err, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "found", "accepted", "F.c")); err == nil {
		t.Error("an accepted source for a function that did not match")
	}
}

func TestSearchFindsASpellingForASixteenBitProgram(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	wrong := []byte{0xb8, 0x01, 0x00, 0xcb}
	c, out, dir := search16Run(t, draft16, right, respeller{right: right, wrong: wrong}, "200")
	if c != 0 || !strings.Contains(out, "1 SAME, 0 still open") {
		t.Fatalf("exit %d, %q", c, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "found", "accepted", "F.c"))
	if err != nil || !strings.HasPrefix(string(got), "// 1:0000 MATCH flags=/Ox size=4\n") {
		t.Errorf("accepted source: %v\n%s", err, got)
	}
}

// A spelling the compiler refuses is left out; the search goes on to the others.
func TestSearchSkipsASpellingTheCompilerRefuses(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	c, out, _ := search16Run(t, draft16, right, respeller{right: right, wrong: []byte{0xb8, 0x01, 0x00, 0xcb}, refuse: true}, "200")
	if c != 0 || !strings.Contains(out, "1 SAME, 0 still open") {
		t.Fatalf("exit %d, %q", c, out)
	}
}

// A source the reader cannot parse is REFUSED, and nothing is written for it.
func TestSearchRefusesASourceItCannotRead(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	c, out, dir := search16Run(t, "void __far F(void)\n{\n\t@@\n}\n", right, respeller{right: right, wrong: right}, "3")
	if c != 0 || !strings.Contains(out, "REFUSED") {
		t.Fatalf("exit %d, %q", c, out)
	}
	for _, folder := range []string{"nearest", "accepted"} {
		if _, err := os.Stat(filepath.Join(dir, "found", folder, "F.c")); err == nil {
			t.Errorf("a file under %s for a source that was refused", folder)
		}
	}
}

// bySwitch stands for a compiler that makes the target's code under /Oxaz alone, and code of another length for G.
type bySwitch struct{ right, near, far []byte }

func (r bySwitch) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := fx.Preprocess("", name, args); done {
		return out, nil
	}
	var out, source string
	aliasing := false
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "/Fo"); ok {
			out = v
		}
		if strings.HasSuffix(a, ".c") {
			source = a
		}
		aliasing = aliasing || a == "/Oa" || a == "/Oxaz"
	}
	text, err := os.ReadFile(source)
	if err != nil {
		return nil, err
	}
	name, code := "F", r.near
	switch {
	case strings.Contains(string(text), " G(void)"):
		name, code = "G", r.far
	case aliasing:
		code = r.right
	}
	return nil, os.WriteFile(out, fx.OMF16(fx.Module16{Name: name, Code: code}), 0o600)
}

func (r bySwitch) RunEnv(ctx context.Context, name string, args, _ []string) ([]byte, error) {
	return r.Run(ctx, name, args)
}

// Functions go nearest first, a function whose source cannot be read goes last, and each is searched under the switch set
// its drafts come nearest with.
func TestSearchOfASixteenBitProgramTakesTheNearestFirstUnderTheBestSwitches(t *testing.T) {
	right := []byte{0xb8, 0x02, 0x00, 0xcb}
	dir := t.TempDir()
	t.Chdir(dir)
	entry := func(name, address string) string {
		return "[[function]]\nname = \"" + name + "\"\nsymbol = \"_" + name + "\"\nsource = \"" + name + ".c\"\naddress = \"" +
			address + "\"\nsize = 4\nflags = \"/Ox\"\n"
	}
	files := map[string][]byte{
		"G.EXE": fx.NE([]fx.NESegment{{Code: true, Data: append(append([]byte{}, right...), right...)}}, nil, nil, nil),
		"F.c":   []byte("void __far F(void)\n{\n}\n"),
		"G.c":   []byte("void __far G(void)\n{\n}\n"),
		"H.c":   []byte("void __far H(void)\n{\n\t@@\n}\n"),
		// The unreadable one is listed first, the far one second and the near one last.
		"f.toml":          []byte(entry("H", "1:0002") + entry("G", "1:0004") + entry("F", "1:0000")),
		"c7/toolset/keep": nil,
	}
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	c := run([]string{"search", "--target", "G.EXE", "--functions", "f.toml", "--compiler", "msc-7.0", "--compiler-dir",
		"c7", "--out", "found", "--tries", "4", "--also", "/Oxaz"}, &stdout, &stderr,
		bySwitch{right: right, near: []byte{0xb8, 0x01, 0x00, 0xcb}, far: []byte{0x90, 0x90, 0x90, 0x90, 0x90, 0xcb}})
	out := stdout.String()
	f, g, h := strings.Index(out, "F 1:0000"), strings.Index(out, "G 1:0004"), strings.Index(out, "H 1:0002")
	if c != 0 || !strings.Contains(out, "1 SAME, 2 still open") || f < 0 || f > g || g > h {
		t.Fatalf("exit %d, %q %q", c, out, stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "found", "accepted", "F.c"))
	if err != nil || !strings.HasPrefix(string(got), "// 1:0000 MATCH flags=/Oxaz size=4\n") {
		t.Errorf("accepted source: %v\n%s", err, got)
	}
	// G came nearest with its own switches, so it is kept under them.
	got, err = os.ReadFile(filepath.Join(dir, "found", "nearest", "G.c"))
	if err != nil || !strings.HasPrefix(string(got), "// 1:0004 OPEN flags=/Ox size=4\n") {
		t.Errorf("nearest source: %v\n%s", err, got)
	}
}
