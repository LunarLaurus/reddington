package identify

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

// Three synthetic functions of 8 bytes: mov eax, N; nop; nop; ret.
var (
	one   = []byte{0xb8, 1, 0, 0, 0, 0x90, 0x90, 0xc3}
	two   = []byte{0xb8, 2, 0, 0, 0, 0x90, 0x90, 0xc3}
	three = []byte{0xb8, 3, 0, 0, 0, 0x90, 0x90, 0xc3}
)

func function(name string, code []byte) libmatch.Candidate {
	return libmatch.Candidate{Name: name, Member: "a.obj", Code: code, Mask: make([]bool, len(code))}
}

// store writes a signature store of lib at dir/toolset/name.sig.gz.
func store(t *testing.T, dir, toolset, name string, lib libmatch.Library) {
	t.Helper()
	data, err := libmatch.EncodeStore(lib)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, toolset), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, toolset, name+storeSuffix), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// program is a PE whose first 16 bytes call the functions that follow at offsets 16 and 24.
func program(t *testing.T) *pe.Image {
	t.Helper()
	text := func([]uint32) []byte {
		b := []byte{
			0xe8, 11, 0, 0, 0, // call +16
			0xe8, 14, 0, 0, 0, // call +24
			0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
		}
		return append(append(b, one...), two...)
	}
	img, err := pe.Parse(x86fixture.PEProgram(0x400000, 32, 0, "KERNEL32.dll", []string{"ExitProcess"}, text))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestTheStartsOfAProgramWithoutATableAreWhatItsCallsLandOn(t *testing.T) {
	img := program(t)
	text := img.Sections[0].VA
	got := CallTargets(img)
	if len(got) != 2 || got[0] != text+16 || got[1] != text+24 {
		t.Fatalf("call targets %#x, want %#x and %#x", got, text+16, text+24)
	}
}

func TestTheToolsetThatNamesMoreRanksFirstAndSaysWhatOnlyItNames(t *testing.T) {
	dir := t.TempDir()
	store(t, dir, "older", "crt.lib", libmatch.Library{Name: "crt.lib", Functions: []libmatch.Candidate{
		function("_one", one), function("_three", three),
	}})
	store(t, dir, "newer", "crt.lib", libmatch.Library{Name: "crt.lib", Functions: []libmatch.Candidate{
		function("_one", one), function("_two", two),
	}})
	if err := os.MkdirAll(filepath.Join(dir, "empty"), 0o750); err != nil {
		t.Fatal(err)
	}
	sets, err := LoadStores(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 || sets[0].Name != "newer" || sets[1].Name != "older" {
		t.Fatalf("toolsets %+v", sets)
	}
	img := program(t)
	window := func(longest int) libmatch.Window {
		return func(start uint32) []byte {
			b, err := img.ReadAt(start, longest)
			if err != nil {
				return nil
			}
			return b
		}
	}
	got := RankPE(CallTargets(img), window, sets)
	want := []Score{{Toolset: "newer", Matched: 2, Only: 1}, {Toolset: "older", Matched: 1}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("ranking %+v, want %+v", got, want)
	}
}

func TestASixteenBitProgramIsRankedByTheSegmentsPlacedInIt(t *testing.T) {
	dir := t.TempDir()
	shape := func(name string, code []byte) libmatch.Shape {
		return libmatch.Shape{Module: name, Name: "_TEXT", Code: code, Mask: make([]bool, len(code))}
	}
	store(t, dir, "has", "crt.lib", libmatch.Library{Name: "crt.lib", Modules: 1,
		Segments: []libmatch.Shape{shape("one", one)}})
	store(t, dir, "hasnot", "crt.lib", libmatch.Library{Name: "crt.lib", Modules: 1,
		Segments: []libmatch.Shape{shape("three", three)}})
	sets, err := LoadStores(dir)
	if err != nil {
		t.Fatal(err)
	}
	img, err := ne.Parse(x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: append(append([]byte{}, two...), one...)}},
		nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := RankNE(img, sets)
	if len(got) != 2 || got[0] != (Score{Toolset: "has", Matched: 1, Only: 1, Bytes: 8}) ||
		got[1] != (Score{Toolset: "hasnot"}) {
		t.Fatalf("ranking %+v", got)
	}
}

func TestAStoreServesOnlyAProgramOfItsWidth(t *testing.T) {
	sets := func(lib libmatch.Library) []Toolset {
		return []Toolset{{Name: "t", Libraries: []libmatch.Library{lib}}}
	}
	functions, segments := []libmatch.Candidate{{Name: "f"}}, []libmatch.Shape{{Module: "m"}}
	for name, c := range map[string]struct {
		lib             libmatch.Library
		sixteen, thirty bool
	}{
		"32-bit OMF":               {libmatch.Library{Bits: 32, Functions: functions, Segments: segments}, false, true},
		"16-bit OMF":               {libmatch.Library{Bits: 16, Functions: functions, Segments: segments}, true, false},
		"no width, functions only": {libmatch.Library{Functions: functions}, false, true},
		"no width, both":           {libmatch.Library{Functions: functions, Segments: segments}, true, true},
		"nothing":                  {libmatch.Library{}, false, false},
	} {
		if got16, got32 := Serves(sets(c.lib), 16), Serves(sets(c.lib), 32); got16 != c.sixteen || got32 != c.thirty {
			t.Errorf("%s: 16-bit %v, 32-bit %v", name, got16, got32)
		}
	}
}

func TestADamagedStoreIsNamed(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x", "bad.lib"+storeSuffix), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStores(dir); err == nil {
		t.Fatal("a damaged store was accepted")
	}
}
