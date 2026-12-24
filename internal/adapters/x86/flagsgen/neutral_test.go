package flagsgen

import (
	"strings"
	"testing"
)

var coff = Target{ObjFormat: "coff"}

// A generator offers exactly the sets it is given, in the order given, and no Borland set the project never used.
func TestTheSetsAreTheOnesGivenInTheirOrder(t *testing.T) {
	sets := []string{"-3 -O2", "-3"}
	g, err := New(baseWith("// 0x0044081d OPEN\n"+body), source, sets, omf)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := g.Generate("h", 0, 1)
	if n := names(got); len(n) != 2 || n[0] != "flags:-3 -O2" || n[1] != "flags:-3" {
		t.Fatalf("candidates = %v, want the two sets in order", n)
	}
}

// A Visual C++ project's sets are checked against the coff allow list, and the header they write reads back through it.
func TestCoffSetsAreCheckedAgainstTheCoffAllowList(t *testing.T) {
	sets := []string{"/O2", "/O1", "/O2 /Oy-", "/Ox /Gy"}
	g, err := New(baseWith("// 0x0044081d OPEN flags=/O2\n"+body), source, sets, coff)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := g.Generate("h", 0, 1)
	if n := names(got); len(n) != 3 || n[0] != "flags:/O1" || n[1] != "flags:/O2 /Oy-" || n[2] != "flags:/Ox /Gy" {
		t.Fatalf("candidates = %v, want every set but the current /O2", n)
	}
	for _, c := range got {
		set, ok, err := coff.headerFlags(c.Files[source])
		if err != nil || !ok || c.Name != "flags:"+set {
			t.Errorf("%s: header reads back as %q, %v, %v", c.Name, set, ok, err)
		}
	}
}

// A set outside the gate's allow list is refused when the generator is built, in either format.
func TestASetOutsideTheAllowListIsRefused(t *testing.T) {
	cases := map[string]struct {
		sets   []string
		target Target
	}{
		"a Borland set on coff":          {[]string{"/O2", "-3 -O1"}, coff},
		"a cl set on omf":                {[]string{"-3", "/O2"}, omf},
		"an include":                     {[]string{"-3", "-Ievil"}, omf},
		"an include on coff":             {[]string{"/Ievil"}, coff},
		"an unknown format":              {[]string{"-3"}, Target{ObjFormat: "elf"}},
		"an unknown compiler":            {[]string{"-3"}, Target{Compiler: "nope"}},
		"a compiler and format":          {[]string{"/O2"}, Target{Compiler: "msvc-7.1", ObjFormat: "omf"}},
		"a cl set on a Borland compiler": {[]string{"/O2"}, Target{Compiler: "borland-4.52"}},
	}
	for name, c := range cases {
		if _, err := New(baseWith("// 0x1 OPEN\n"+body), source, c.sets, c.target); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNoSetsIsAnErrorAndRepeatsAreDropped(t *testing.T) {
	if _, err := New(baseWith("// 0x1 OPEN\n"+body), source, nil, omf); err == nil || !strings.Contains(err.Error(), "no switch sets") {
		t.Errorf("no sets: err = %v", err)
	}
	g, err := New(baseWith("// 0x1 OPEN\n"+body), source, []string{"-3", " -3 ", "-3  -O1", "-3 -O1"}, omf)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := g.Generate("h", 0, 1); len(got) != 2 {
		t.Fatalf("%v, want -3 and -3 -O1 once each", names(got))
	}
}

// A runnable profile is named to the gate, as --compiler does; the others (a frame, a family-name prefix) go by format.
func TestTargetForFollowsTheGate(t *testing.T) {
	cases := map[string]Target{
		"":                {ObjFormat: "omf"}, // the gate's default with neither --compiler nor --obj-format
		"borland-4.52":    {Compiler: "borland-4.52"},
		"msvc-7.1":        {Compiler: "msvc-7.1"},
		"msvc-6.0":        {ObjFormat: "coff"}, // a frame the gate cannot run
		"borland-cpp-4.5": {ObjFormat: "omf"},  // a name that begins with the family's
		"msvc-9.9":        {ObjFormat: "coff"},
		"msc-7.0":         {Compiler: "msc-7.0"},
	}
	for id, want := range cases {
		got, err := TargetFor(id)
		if err != nil || got != want {
			t.Errorf("TargetFor(%q) = %+v, %v, want %+v", id, got, err, want)
		}
	}
	for _, id := range []string{"ido5.3-recomp", "borlandx", "watcom-11"} {
		if _, err := TargetFor(id); err == nil {
			t.Errorf("TargetFor(%q) gave a target for a compiler with no switch rules", id)
		}
	}
}
