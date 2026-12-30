package gate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	fx "reddington/internal/adapters/x86/x86fixture"
)

// neProgram writes a 16-bit program and returns its absolute path.
func neProgram(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "p16.exe")
	if err := os.WriteFile(p, fx.NE([]fx.NESegment{{Code: true, Data: make([]byte, 16)}}, nil, nil, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// peProgram writes the header of a 32-bit program and returns its absolute path.
func peProgram(t *testing.T) string {
	t.Helper()
	head := make([]byte, 0x48)
	copy(head, "MZ")
	head[0x3c] = 0x40
	copy(head[0x40:], "PE")
	p := filepath.Join(t.TempDir(), "p32.exe")
	if err := os.WriteFile(p, head, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// scanAs scans a tree that holds only files, under the policy of a run of the family named for the program target.
func scanAs(t *testing.T, family, target string, files map[string]string) error {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fn := Function{Name: "F", Source: "f.asm"}
	cfg := Config{Target: target, Function: fn, Functions: []Function{fn}}
	return ScanTreeWith(root, treePolicyFor(families[family], cfg))
}

// A 16-bit program's tree holds its C sources beside its assembly, so a run of an assembler profile reads them as the C
// compiler's run does, and allows nothing more.
func TestASixteenBitAssemblerRunLetsTheCSourcesDeclareBasedExterns(t *testing.T) {
	ne := neProgram(t)
	for _, family := range []string{"masm16", "ml16"} {
		if err := scanAs(t, family, ne, map[string]string{"a.c": basedSrc}); err != nil {
			t.Errorf("%s: %v", family, err)
		}
		for name, files := range map[string]map[string]string{
			"a header":             {"a.h": basedSrc},
			"an include file":      {"a.inc": basedSrc},
			"a definition":         {"a.c": "static int __based(__segname(\"_CODE\")) x;"},
			"a macro":              {"a.c": "#define B __based"},
			"a chosen address":     {"a.c": "extern int __based((__segment)0x40) x;"},
			"_emit":                {"a.c": basedSrc + "void f() { _emit 0x90 }"},
			"naked":                {"a.c": basedSrc + "void __declspec(naked) f() {}"},
			"inline assembly":      {"a.c": basedSrc + "void f() { __asm nop }"},
			"an include of a file": {"a.c": basedSrc, "b.c": "#include \"a.c\"\n"},
		} {
			if err := scanAs(t, family, ne, files); !errors.As(err, new(*RefusedError)) {
				t.Errorf("%s, %s: err = %v", family, name, err)
			}
		}
	}
}

func TestNoThirtyTwoBitRunLetsASourceDeclareABasedExtern(t *testing.T) {
	ne, pe := neProgram(t), peProgram(t)
	absent := filepath.Join(t.TempDir(), "absent.exe")
	for family, targets := range map[string][]string{
		"masm16": {pe, "", absent}, "ml16": {pe, "", absent},
		"masm386": {pe, ne}, "msvc": {pe, ne}, "msc386": {pe, ne}, "borland": {pe, ne},
	} {
		for _, target := range targets {
			if err := scanAs(t, family, target, map[string]string{"a.c": basedSrc}); !errors.As(err, new(*RefusedError)) {
				t.Errorf("%s, target %q: err = %v", family, target, err)
			}
		}
	}
}
