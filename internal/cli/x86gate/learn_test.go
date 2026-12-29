package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

func TestAddSymbolsRefusesAFileItCannotAddTo(t *testing.T) {
	for name, c := range map[string][2]string{
		"no file":  {"", ""},
		"pinned":   {"symbols.toml", strings.Repeat("0", 64)},
		"a MAPSYM": {"GAME.SYM", ""},
	} {
		if checkSymbolFile(c[0], c[1]) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := checkSymbolFile("symbols.toml", ""); err != nil {
		t.Error(err)
	}
}

func TestANameTheLibrariesPutAtTwoPlacesHasNoProof(t *testing.T) {
	l := &learner{library: map[string][]uint32{"_a": {0x401000, 0x402000}, "_b": {0x403000}}, found: map[string]*proof{}}
	if p := l.prove(gate.Config{}, "_a", 0, nil); p != nil {
		t.Errorf("_a proven at %#x", p.address)
	}
	if p := l.prove(gate.Config{}, "_b", 0, nil); p == nil || p.address != 0x403000 {
		t.Errorf("_b: %v", p)
	}
	if p := l.prove(gate.Config{}, "_c", 0, nil); p != nil {
		t.Errorf("a name nothing places is proven at %#x", p.address)
	}
}

// The address a reference implies adds nothing by itself: the name has to be proven, and the two have to agree.
func TestANameIsAddedOnlyWhenItsProofAgreesWithTheReference(t *testing.T) {
	// push ebp; mov ebp, esp; call 0x00402000; pop ebp; ret
	target := []byte{0x55, 0x8b, 0xec, 0xe8, 0xf8, 0x0f, 0x00, 0x00, 0x5d, 0xc3}
	object := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_g", Rel: true}}}})
	for name, c := range map[string]struct {
		library map[string][]uint32
		same    bool
		note    string
	}{
		"proven where the target calls": {map[string][]uint32{"_g": {0x402000}}, true, ""},
		"proven elsewhere":              {map[string][]uint32{"_g": {0x402010}}, false, "_g is at 0x00402010"},
		"no proof":                      {map[string][]uint32{}, false, "SUGGEST _g 0x00402000"},
	} {
		keepTree(t, map[string]string{"src/f.cpp": openHead + "int f() { return g(); }\n"})
		if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, target), 0o600); err != nil {
			t.Fatal(err)
		}
		dir, err := filepath.Abs("cc")
		if err != nil {
			t.Fatal(err)
		}
		cfg := gate.Config{Target: "WIDGET.EXE", CompilerDir: filepath.ToSlash(dir),
			Function: gate.Function{Name: "f", Source: "src/f.cpp", Address: 0x401000, Size: len(target), Flags: "-3"}}
		l := &learner{library: c.library, found: map[string]*proof{}}
		v, symbols, used, notes, err := l.check(cfg, &byPath{objects: map[string][]byte{"src/f.cpp": object}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.Same != c.same || (len(used) == 1) != c.same || (symbols["_g"] != 0) != c.same {
			t.Errorf("%s: same %v, used %v, symbols %v", name, v.Same, used, symbols)
		}
		if c.note != "" && !strings.Contains(strings.Join(notes, "\n"), c.note) {
			t.Errorf("%s: notes %q", name, notes)
		}
	}
}

func TestTheIdentifierInsideADecoratedName(t *testing.T) {
	for name, want := range map[string]string{
		"_strncpy": "strncpy", "_Sleep@4": "Sleep", "?draw@Port@@QAEXXZ": "draw", "@Far@8": "Far", "??0Port@@QAE@XZ": "",
	} {
		if got := identifierOf(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestWrittenSymbolsLoadAndSayTheirProof(t *testing.T) {
	path := filepath.Join(t.TempDir(), "symbols.toml")
	if err := os.WriteFile(path, []byte("[[symbol]]\nname = \"held\"\naddress = \"0x00401000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeSymbols(path, map[string]proof{"_b": {"_b", 0x403000, "a library places it"}}, &out); err != nil {
		t.Fatal(err)
	}
	got, err := gate.LoadSymbols(path, "")
	raw, _ := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	if err != nil || got["_b"] != 0x403000 || got["held"] != 0x401000 || !strings.Contains(string(raw), "# proof: a library") {
		t.Fatalf("%v, %v:\n%s", got, err, raw)
	}
	if !strings.Contains(out.String(), "ADDED _b 0x00403000") {
		t.Errorf("stdout: %s", out.String())
	}
}
