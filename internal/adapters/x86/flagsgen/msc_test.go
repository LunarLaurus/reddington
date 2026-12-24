package flagsgen

import (
	"strings"
	"testing"

	"reddington/internal/engine"
)

const mscSource = "src/simantw/Foo.c"

func mscBase(header string) map[string][]byte {
	return map[string][]byte{mscSource: []byte(header + "\nint Foo(void) { return 0; }\n")}
}

func candidateFlags(t *testing.T, cands []engine.Candidate, base map[string][]byte) []string {
	t.Helper()
	var out []string
	for _, c := range cands {
		text := string(c.Files[mscSource])
		line := strings.SplitN(text, "\n", 2)[0]
		out = append(out, line[strings.Index(line, "flags=")+len("flags="):])
		if rest := strings.SplitN(text, "\n", 2)[1]; rest != strings.SplitN(string(base[mscSource]), "\n", 2)[1] {
			t.Errorf("%s changed more than the header line", c.Name)
		}
	}
	return out
}

func mscTarget(t *testing.T) Target {
	t.Helper()
	target, err := TargetFor("msc-7.0")
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestTheBorlandSetsAreRefusedForAnMSCHeader(t *testing.T) {
	// A header read under the Borland switch list has no /AM: the fault NewVaried ends by reading it under the MSC list.
	borland, err := TargetFor("borland-4.52")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(mscBase("// 1:552a OPEN flags=/AM /G2 /Ox /Gs size=6"), mscSource, []string{"-3"}, borland); err == nil {
		t.Fatal("a Borland target accepted an MSC header; the test no longer shows the fault")
	}
}

func TestNewVariedVariesTheOptimisationAndThePrologueOfTheHeadersOwnSet(t *testing.T) {
	base := mscBase("// 1:552a OPEN flags=/AM /G2 /Ox /Gs size=6")
	g, err := NewVaried(base, mscSource, nil, mscTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	cands, err := g.Generate("salt", 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := candidateFlags(t, cands, base)
	want := []string{
		"/AM /G2 /Os /Gs size=6", "/AM /G2 /Ot /Gs size=6", "/AM /G2 /Od /Gs size=6",
		"/AM /G2 /O1 /Gs size=6", "/AM /G2 /O2 /Gs size=6", "/AM /G2 /Ox size=6",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("candidates =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestNewVariedAddsThePrologueSwitchWhenTheSetLacksIt(t *testing.T) {
	base := mscBase("// 1:552a OPEN flags=/AM /G2 /Ox")
	g, err := NewVaried(base, mscSource, nil, mscTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	cands, _ := g.Generate("salt", 0, 1)
	got := candidateFlags(t, cands, base)
	if last := got[len(got)-1]; last != "/AM /G2 /Ox /Gs" {
		t.Errorf("last candidate = %q, want the set with /Gs added", last)
	}
}

func TestNewVariedUsesTheProjectsSetsWhenTheHeaderHasNone(t *testing.T) {
	base := mscBase("// 1:552a OPEN size=6")
	g, err := NewVaried(base, mscSource, []string{"/AM /G2 /Ox /Gs", "/AM /G2 /Os"}, mscTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	cands, _ := g.Generate("salt", 0, 1)
	got := candidateFlags(t, cands, base)
	if len(got) != 2 || got[0] != "/AM /G2 /Ox /Gs size=6" && got[0] != "/AM /G2 /Ox /Gs" {
		t.Errorf("candidates = %q", got)
	}
	if _, err := NewVaried(base, mscSource, nil, mscTarget(t)); err == nil {
		t.Error("a header with no flags and no project sets gave no error: there is nothing to vary")
	}
}

func TestNewVariedGivesNoCandidatesToAMatchedFunctionAndRefusesAForeignSwitch(t *testing.T) {
	g, err := NewVaried(mscBase("// 1:552a MATCH flags=/AM /G2 /Ox /Gs size=6"), mscSource, nil, mscTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	if cands, _ := g.Generate("salt", 0, 1); len(cands) != 0 {
		t.Errorf("a matched function got %d candidates", len(cands))
	}
	if _, err := NewVaried(mscBase("// 1:552a OPEN flags=-3 -O1"), mscSource, nil, mscTarget(t)); err == nil {
		t.Error("a Borland set in an MSC header was accepted")
	}
}
