package flagsgen

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/engine"
	"reddington/internal/shard"
)

var _ engine.Generator = (*Generator)(nil)

const source = "src/f.cpp"

var allSets = []string{"-3", "-3 -r-", "-3 -O1", "-3 -O1 -r-", "-3 -O2", "-3 -O2 -r-"}

func baseWith(text string) map[string][]byte {
	return map[string][]byte{
		source:          []byte(text),
		"include/t.h":   []byte("typedef int T;\n"),
		"src/other.cpp": []byte("// 0x00401000 OPEN flags=-4\nint g();\n"),
	}
}

// omf is the target of a Borland project; newOMF builds a generator over the six Borland sets this package once held.
var omf = Target{ObjFormat: "omf"}

func newOMF(base map[string][]byte, src string) (*Generator, error) {
	return New(base, src, allSets, omf)
}

const body = "extern void fn_0043f799();\nint f() { return 0; }\n"

func names(cs []engine.Candidate) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func TestAllSixSetsWhenTheHeaderHasNoFlags(t *testing.T) {
	g, err := newOMF(baseWith("// 0x0044081d OPEN\n"+body), source)
	if err != nil {
		t.Fatal(err)
	}
	if g.Kind() != "flags" {
		t.Fatalf("kind = %q", g.Kind())
	}
	got, err := g.Generate("basehash", 0, 1)
	if err != nil || len(got) != 6 {
		t.Fatalf("%d candidates, err %v: %v", len(got), err, names(got))
	}
	for i, c := range got {
		want := "// 0x0044081d OPEN flags=" + allSets[i] + "\n" + body
		if c.Name != "flags:"+allSets[i] || c.Kind != "flags" || len(c.Files) != 1 || string(c.Files[source]) != want {
			t.Errorf("candidate %d = %q %q %q", i, c.Name, c.Kind, c.Files[source])
		}
	}
}

func TestACandidateIsAOneLineEditOfTheSourceHeader(t *testing.T) {
	cases := map[string]string{ // base text -> the text for the set "-3 -O2"
		"// 0x1 OPEN flags=-3 -O1\n" + body:         "// 0x1 OPEN flags=-3 -O2\n" + body,
		"// 0x1 OPEN flags=-4\r\n" + body:           "// 0x1 OPEN flags=-3 -O2\r\n" + body,
		"// 0x1 OPEN\n// notes: x\n" + body:         "// 0x1 OPEN flags=-3 -O2\n// notes: x\n" + body,
		"// notes\n// 0x1 OPEN flags=-4  \n" + body: "// notes\n// 0x1 OPEN flags=-3 -O2\n" + body,
		body:                       "// flags=-3 -O2\n" + body,
		"\n\n// 0x1 OPEN\n" + body: "\n\n// 0x1 OPEN flags=-3 -O2\n" + body,
	}
	for base, want := range cases {
		g, err := newOMF(baseWith(base), source)
		if err != nil {
			t.Fatalf("%q: %v", base, err)
		}
		got, _ := g.Generate("h", 0, 1)
		var found bool
		for _, c := range got {
			if c.Name == "flags:-3 -O2" {
				found = true
				if string(c.Files[source]) != want {
					t.Errorf("base %q:\n got %q\nwant %q", base, c.Files[source], want)
				}
				// The edit reads back through the gate's own strict parser.
				if flags, ok, err := gate.HeaderFlags(c.Files[source], "omf"); err != nil || !ok || flags != "-3 -O2" {
					t.Errorf("base %q: the edited header reads back as %q, %v, %v", base, flags, ok, err)
				}
			}
		}
		if !found {
			t.Errorf("base %q: no -3 -O2 candidate in %v", base, names(got))
		}
	}
}

func TestOnlyTheSourceChangesInACandidate(t *testing.T) {
	base := baseWith("// 0x1 OPEN\n" + body)
	g, _ := newOMF(base, source)
	got, _ := g.Generate("h", 0, 1)
	for _, c := range got {
		if len(c.Files) != 1 {
			t.Errorf("%s changes %d files", c.Name, len(c.Files))
		}
		// Past the header line the source is byte-identical.
		edited := string(c.Files[source])
		if !strings.HasSuffix(edited, "\n"+body) {
			t.Errorf("%s changed more than the header: %q", c.Name, edited)
		}
	}
}

func TestTheCurrentSetIsOmitted(t *testing.T) {
	for header, omitted := range map[string]string{
		"// 0x0044081d OPEN flags=-3 -O1":     "-3 -O1",
		"// 0x0044081d OPEN flags=-3  -O1  ":  "-3 -O1", // spacing is normalised
		"// 0x0044081d OPEN flags=-3":         "-3",
		"// 0x0044081d OPEN flags=-3 -O2 -r-": "-3 -O2 -r-",
	} {
		g, err := newOMF(baseWith(header+"\n"+body), source)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := g.Generate("h", 0, 1)
		if len(got) != 5 {
			t.Errorf("%q: %d candidates", header, len(got))
		}
		for _, c := range got {
			if c.Name == "flags:"+omitted {
				t.Errorf("%q: the current set %q was proposed", header, omitted)
			}
		}
	}
	// A current set that is not one of the six removes nothing.
	g, _ := newOMF(baseWith("// 0x0044081d OPEN flags=-4\n"+body), source)
	if got, _ := g.Generate("h", 0, 1); len(got) != 6 {
		t.Errorf("a foreign current set removed a candidate: %v", names(got))
	}
}

func TestAHeaderThatBreaksTheRulesIsAnError(t *testing.T) {
	for name, header := range map[string]string{
		"two flags=":                   "// 0x1 OPEN flags=-3 flags=-4",
		"an include":                   "// 0x1 OPEN flags=-3 -Ievil",
		"empty flags":                  "// 0x1 OPEN flags=",
		"a comment after the switches": "// 0x1 OPEN flags=-3 -O1 // after",
	} {
		if _, err := newOMF(baseWith(header+"\n"+body), source); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOnlyTheHeaderOfTheNamedSourceIsRead(t *testing.T) {
	g, err := newOMF(baseWith("// 0x0044081d OPEN\n"+body), source) // other.cpp says flags=-4, f.cpp says nothing
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := g.Generate("h", 0, 1); len(got) != 6 {
		t.Fatalf("%v", names(got))
	}
	// flags= in the body (not the header comment) is ignored, and the edit goes into the header, not the body.
	text := "// 0x1 OPEN\nint f() { return 0; } // flags=-3\n"
	g, err = newOMF(map[string][]byte{"f.cpp": []byte(text)}, "f.cpp")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := g.Generate("h", 0, 1)
	if len(got) != 6 || string(got[0].Files["f.cpp"]) != "// 0x1 OPEN flags=-3\nint f() { return 0; } // flags=-3\n" {
		t.Fatalf("%d candidates, first %q", len(got), got[0].Files["f.cpp"])
	}
}

func TestShardingByPosition(t *testing.T) {
	g, _ := newOMF(baseWith("// 0x0044081d OPEN\n"+body), source)
	seen := map[string]int{}
	for index := 0; index < 4; index++ {
		got, err := g.Generate("h", index, 4)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range got {
			seen[c.Name]++
			pos := -1
			for p, s := range allSets {
				if "flags:"+s == c.Name {
					pos = p
				}
			}
			if pos%4 != index {
				t.Errorf("%s (position %d) is in shard %d of 4", c.Name, pos, index)
			}
		}
	}
	if len(seen) != 6 {
		t.Fatalf("shards cover %d candidates, want 6", len(seen))
	}
	for name, n := range seen {
		if n != 1 {
			t.Errorf("%s appears in %d shards", name, n)
		}
	}
	// Positions count after the current set is omitted.
	g, _ = newOMF(baseWith("// 0x0044081d OPEN flags=-3\n"+body), source)
	first, _ := g.Generate("h", 0, 5)
	if len(first) != 1 || first[0].Name != "flags:-3 -r-" {
		t.Fatalf("shard 0 of 5 = %v", names(first))
	}
}

func TestInvalidShardsAndSources(t *testing.T) {
	g, _ := newOMF(baseWith("// 0x1 OPEN\n"+body), source)
	for _, c := range [][2]int{{0, 0}, {0, -1}, {-1, 2}, {2, 2}, {5, 2}} {
		if _, err := g.Generate("h", c[0], c[1]); err == nil {
			t.Errorf("shard %d of %d accepted", c[0], c[1])
		}
	}
	if _, err := newOMF(baseWith("// 0x1 OPEN\n"+body), "src/missing.cpp"); err == nil {
		t.Error("a source that is not in the base tree was accepted")
	}
	if _, err := newOMF(baseWith("// 0x1 OPEN\n"+body), ""); err == nil {
		t.Error("an empty source was accepted")
	}
	if _, err := newOMF(nil, source); err == nil {
		t.Error("an empty base tree was accepted")
	}
}

func TestCandidatesAreIndependentAndTheBaseIsNotChanged(t *testing.T) {
	base := baseWith("// 0x0044081d OPEN\n" + body)
	g, _ := newOMF(base, source)
	first, _ := g.Generate("h", 0, 1)
	first[0].Files[source][0] = 'X'
	delete(first[1].Files, source)
	second, _ := g.Generate("h", 0, 1)
	if !bytes.HasPrefix(second[0].Files[source], []byte("// 0x0044081d OPEN flags=-3\n")) || second[1].Files[source] == nil {
		t.Fatal("a change to one result reached the next call")
	}
	base[source][0] = 'Z'
	third, _ := g.Generate("h", 0, 1)
	if len(third) != 6 || !bytes.HasPrefix(third[0].Files[source], []byte("// ")) {
		t.Fatal("a change to the base after New changed the generator")
	}
}

func TestEverySetIsOnTheGateAllowListAndHasItsOwnKey(t *testing.T) {
	base := baseWith("// 0x0044081d OPEN\n" + body)
	g, _ := newOMF(base, source)
	got, _ := g.Generate("h", 0, 1)
	keys := map[string]string{}
	for _, c := range got {
		set, ok, err := gate.HeaderFlags(c.Files[source], "omf")
		if err != nil || !ok {
			t.Fatalf("%s: the header does not read back: %v", c.Name, err)
		}
		if c.Name != "flags:"+set {
			t.Errorf("name %q does not match the set %q", c.Name, set)
		}
		key := shard.CandidateKey("salt", c.Name, base, c.Files)
		if other, dup := keys[key]; dup {
			t.Errorf("%s and %s have the same key", c.Name, other)
		}
		keys[key] = c.Name
	}
}

// stubCompiler stands in for the compiler of the oracle: the function compiles to the original bytes only under -O1.
type stubCompiler struct{ matching, other []byte }

func (s stubCompiler) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	obj := s.other
	for _, a := range args {
		if a == "-O1" {
			obj = s.matching
		}
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			defer func() { _ = os.WriteFile(p, obj, 0o600) }()
		}
	}
	return nil, nil
}

// TestTheHeaderEditReachesTheGate lays each candidate's files over a copy of the base tree, as the scorer and the verifier
// do, runs the gate with --flags-from-header semantics, and checks that exactly the -O1 sets match.
func TestTheHeaderEditReachesTheGate(t *testing.T) {
	code := []byte{0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3}
	matching := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0xc3}, Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_g", Rel: true}}}})
	other := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}}})
	base := baseWith("// 0x00401000 OPEN\n" + body)
	g, _ := newOMF(base, source)
	candidates, _ := g.Generate("h", 0, 1)
	matches := map[string]bool{}
	for _, c := range candidates {
		dir := t.TempDir()
		t.Chdir(dir)
		for path, data := range base {
			write(t, filepath.Join(dir, filepath.FromSlash(path)), data)
		}
		for path, data := range c.Files {
			write(t, filepath.Join(dir, filepath.FromSlash(path)), data)
		}
		write(t, "target.exe", x86fixture.PE(0x400000, code))
		cfg := gate.Config{
			Target: "target.exe", CompilerDir: "cc", FlagsFromHeader: true, Symbols: map[string]uint32{"_g": 0x402000},
			Function: gate.Function{Name: "f", Source: source, Address: 0x401000, Size: len(code), Flags: "-3"},
		}
		v, err := gate.Check(context.Background(), cfg, stubCompiler{matching: matching, other: other})
		var refused *gate.RefusedError
		if err != nil && !errors.As(err, &refused) {
			t.Fatalf("%s: %v", c.Name, err)
		}
		matches[c.Name] = err == nil && v.Same
	}
	for _, set := range allSets {
		if want := strings.Contains(set, "-O1"); matches["flags:"+set] != want {
			t.Errorf("flags:%s matched = %v, want %v", set, matches["flags:"+set], want)
		}
	}
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAHeaderEditKeepsTheKeysAfterTheSwitches(t *testing.T) {
	got := string(withFlags([]byte("// 0x0044081d OPEN flags=-3 size=6\nint f();\n"), "-3 -O1"))
	want := "// 0x0044081d OPEN flags=-3 -O1 size=6\nint f();\n"
	if got != want {
		t.Fatalf("withFlags = %q, want %q", got, want)
	}
}

func TestNothingIsProposedForAFunctionThatAlreadyMatches(t *testing.T) {
	for _, header := range []string{
		"// 0x0044081d MATCH flags=-3 -O1 size=6", "// 0x0044081d MATCH", "// 0x0044081d MATCH flags=-3 -O2 -r-",
	} {
		g, err := newOMF(baseWith(header+"\n"+body), source)
		if err != nil {
			t.Fatalf("%q: %v", header, err)
		}
		for _, shards := range []int{1, 3} {
			for index := 0; index < shards; index++ {
				got, err := g.Generate("h", index, shards)
				if err != nil || len(got) != 0 {
					t.Fatalf("%q shard %d of %d: %d candidates, err %v: a matched function gets no switch-set candidates", header, index, shards, len(got), err)
				}
			}
		}
	}
	// Only the state word decides: OPEN and a header with no state still get candidates.
	for _, header := range []string{"// 0x0044081d OPEN flags=-3", "// 0x0044081d", "// a note about MATCH"} {
		g, _ := newOMF(baseWith(header+"\n"+body), source)
		if got, _ := g.Generate("h", 0, 1); len(got) == 0 {
			t.Errorf("%q: no candidates", header)
		}
	}
}
