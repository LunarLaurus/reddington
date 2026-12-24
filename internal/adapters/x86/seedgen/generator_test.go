package seedgen

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

// countedCtor is a Borland constructor that only counts the object, then padding and the next function's first byte:
// the gap of an open function, as a worker reads it from the target.
var countedCtor = []byte{0x55, 0x8b, 0xec, 0xa1, 0x40, 0x10, 0x40, 0x00, 0xff, 0x00, 0x8b, 0x45, 0x08, 0x5d, 0xc3, 0x90, 0x55}

func countedImage(t *testing.T) *pe.Image {
	t.Helper()
	image := append(append([]byte(nil), countedCtor...), make([]byte, 0x60-len(countedCtor))...)
	img, err := pe.Parse(x86fixture.PE(0x400000, image))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// The worker's seeds generator writes each reader candidate of an open function as the whole source file, sized by the
// extent of the function's code, one candidate per switch set.
func TestTheSeedsGeneratorWritesTheReaderSourceOfAnOpenFunction(t *testing.T) {
	g, err := NewGenerator(map[string][]byte{}, "src/ww_00401000.cpp", 0x401000, countedCtor, countedImage(t),
		[]string{"-3", "-3 -r-"})
	if err != nil {
		t.Fatal(err)
	}
	if g.Kind() != GeneratorKind {
		t.Errorf("Kind = %q", g.Kind())
	}
	all, err := g.Generate("", 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("%d candidates, want one per switch set: %+v", len(all), all)
	}
	for i, flags := range []string{"-3", "-3 -r-"} {
		c := all[i]
		src := string(c.Files["src/ww_00401000.cpp"])
		if c.Kind != GeneratorKind || !strings.HasPrefix(c.Name, "seeds:ctor:") || !strings.HasSuffix(c.Name, ":"+flags) ||
			len(c.Files) != 1 {
			t.Errorf("candidate %d: %s %s, %d files", i, c.Kind, c.Name, len(c.Files))
		}
		if !strings.HasPrefix(src, "// 0x00401000 MATCH flags="+flags+" size=15\n") || !strings.Contains(src, "++*g_00401040;") {
			t.Errorf("candidate %d source:\n%s", i, src)
		}
	}
	// Shards split the fixed order, position % count == index.
	if one, _ := g.Generate("", 1, 2); len(one) != 1 || one[0].Name != all[1].Name {
		t.Errorf("shard 1 of 2 = %+v", one)
	}
	if _, err := g.Generate("", 2, 2); err == nil {
		t.Error("an out-of-range shard was accepted")
	}
}

// A source the project already matched gets no candidates, and neither does a function no reader takes, or a candidate
// that needs symbols or more functions than its own: the pinned gate command cannot add them, so such kinds stay with
// the rounds command.
func TestTheSeedsGeneratorOffersNothingItCannotGateAlone(t *testing.T) {
	matched := map[string][]byte{"src/a.cpp": []byte("// 0x00401000 MATCH flags=-3 size=15\n")}
	if g, err := NewGenerator(matched, "src/a.cpp", 0x401000, countedCtor, countedImage(t), []string{"-3"}); err != nil {
		t.Fatal(err)
	} else if c, _ := g.Generate("", 0, 1); len(c) != 0 {
		t.Errorf("a matched source got %d candidates", len(c))
	}
	open := map[string][]byte{"src/a.cpp": []byte("// 0x00401000 OPEN flags=-3\n")}
	if g, err := NewGenerator(open, "src/a.cpp", 0x401000, countedCtor, countedImage(t), []string{"-3"}); err != nil {
		t.Fatal(err)
	} else if c, _ := g.Generate("", 0, 1); len(c) != 1 {
		t.Errorf("an OPEN source got %d candidates, want 1", len(c))
	}
	junk := []byte{0x0f, 0x0b, 0xc3} // ud2; ret: no reader takes it
	if g, err := NewGenerator(nil, "src/a.cpp", 0x401000, junk, countedImage(t), []string{"-3"}); err != nil {
		t.Fatal(err)
	} else if c, _ := g.Generate("", 0, 1); len(c) != 0 {
		t.Errorf("an unread function got %d candidates", len(c))
	}
	// A start-up function's candidate carries its class's symbols, so the generator leaves it to the rounds command.
	startup := []byte{0x55, 0x8b, 0xec, 0x83, 0xc4, 0xe0, 0xb8, 0x50, 0x10, 0x40, 0x00, 0xe8, 0x30, 0x00, 0x00, 0x00,
		0x66, 0xc7, 0x45, 0xf0, 0x08, 0x00, 0x68, 0x58, 0x10, 0x40, 0x00, 0xe8, 0x24, 0x00, 0x00, 0x00, 0x59, 0x8b, 0x45, 0xe0,
		0x64, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x8b, 0xe5, 0x5d, 0xc3}
	image := append(append([]byte(nil), startup...), make([]byte, 0x100-len(startup))...)
	copy(image[0x40:], []byte{0x60, 0x10, 0x40, 0x00})
	desc := make([]byte, 0x30)
	desc[0], desc[6] = 1, 0x30
	copy(desc[0x28:], []byte{0x48, 0x10, 0x40, 0x00})
	copy(image[0x60:], append(desc, []byte("Ant\x00")...))
	img, err := pe.Parse(x86fixture.PE(0x400000, image))
	if err != nil {
		t.Fatal(err)
	}
	if _, cands, ok := For(startup, 0x401000, img, []string{"-3"}); !ok || len(cands) == 0 {
		t.Fatal("the start-up fixture is not read")
	}
	if g, err := NewGenerator(nil, "src/a.cpp", 0x401000, startup, img, []string{"-3"}); err != nil {
		t.Fatal(err)
	} else if c, _ := g.Generate("", 0, 1); len(c) != 0 {
		t.Errorf("a candidate with symbols of its own was offered: %d", len(c))
	}
	if _, err := NewGenerator(nil, "", 0x401000, countedCtor, countedImage(t), []string{"-3"}); err == nil {
		t.Error("an empty source path was accepted")
	}
}

// A generator with no candidates says why, so a run's log shows which code shapes no reader takes.
func TestTheSeedsGeneratorSaysWhyItHasNoCandidates(t *testing.T) {
	img := countedImage(t)
	matched := map[string][]byte{"src/a.cpp": []byte("// 0x00401000 MATCH flags=-3 size=15\n")}
	g, err := NewGenerator(matched, "src/a.cpp", 0x401000, countedCtor, img, []string{"-3"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g.Why(), "MATCH") {
		t.Errorf("a matched source: why = %q", g.Why())
	}
	// ud2; ret has a straight-line end and no call: the wrapper reader's own reason is given.
	g, err = NewGenerator(nil, "src/a.cpp", 0x401000, []byte{0x0f, 0x0b, 0xc3}, img, []string{"-3"})
	if err != nil {
		t.Fatal(err)
	}
	if g.Why() == "" || !strings.Contains(g.Why(), "no call") {
		t.Errorf("an unread function: why = %q, want the wrapper reader's reason", g.Why())
	}
	// No ret at all: the extent of the function cannot be found.
	g, err = NewGenerator(nil, "src/a.cpp", 0x401000, []byte{0x90, 0x90, 0x90}, img, []string{"-3"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g.Why(), "end") {
		t.Errorf("code with no end: why = %q", g.Why())
	}
	// A generator that has candidates has nothing to explain.
	g, err = NewGenerator(nil, "src/a.cpp", 0x401000, countedCtor, img, []string{"-3"})
	if err != nil {
		t.Fatal(err)
	}
	if g.Why() != "" {
		t.Errorf("a generator with candidates: why = %q", g.Why())
	}
}

// newExpressionImage is a program with one new-expression at 0x401000 and the library's frame handler at x86fixture.FrameHandler,
// which the candidate's source cannot name and so carries as a symbol.
func newExpressionImage(t *testing.T) (*pe.Image, []byte) {
	t.Helper()
	p := x86fixture.NewExpressionProgram()
	img, err := pe.Parse(p.Image)
	if err != nil {
		t.Fatal(err)
	}
	return img, p.Function
}

// A candidate that needs a symbol of its own (the library's frame handler) is offered only when the project's pinned symbol
// map already holds that name at that address: the map is the project's, the candidate adds nothing to it.
func TestACandidateWithSymbolsIsOfferedOnlyWhenTheProjectsMapHoldsThem(t *testing.T) {
	img, fn := newExpressionImage(t)
	sets := []string{"/O2"}
	count := func(known map[string]uint32) int {
		g, err := NewGeneratorWithSymbols(nil, "src/a.cpp", 0x401000, fn, img, sets, known)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := g.Generate("", 0, 1)
		return len(c)
	}
	if n := count(nil); n != 0 {
		t.Errorf("with no symbol map: %d candidates", n)
	}
	if n := count(map[string]uint32{"___CxxFrameHandler": x86fixture.FrameHandler}); n != 1 {
		t.Errorf("with the symbol in the map: %d candidates, want 1", n)
	}
	if n := count(map[string]uint32{"___CxxFrameHandler": x86fixture.FrameHandler + 4}); n != 0 {
		t.Errorf("with the symbol at another address: %d candidates", n)
	}
	g, _ := NewGeneratorWithSymbols(nil, "src/a.cpp", 0x401000, fn, img, sets, nil)
	if !strings.Contains(g.Why(), "___CxxFrameHandler") {
		t.Errorf("why = %q, want it to name the symbol the map lacks", g.Why())
	}
}
