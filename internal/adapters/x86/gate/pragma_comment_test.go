package gate

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// A toolset header names a library with #pragma comment, which only tells the linker: it changes no code. A header may; a
// source may not, and no other form of the pragma passes anywhere.
func TestAHeaderMayNameALibrary(t *testing.T) {
	for name, tc := range map[string]struct {
		file, text string
		passes     bool
	}{
		"library in a header":   {"h.h", "#pragma comment(lib, \"winmm.lib\")\n", true},
		"with a comment behind": {"h.h", "  # pragma comment ( lib , \"a-b_c+1.lib\" ) // sound\r\n", true},
		"library in a source":   {"s.cpp", "#pragma comment(lib, \"winmm.lib\")\n", false},
		"a linker option":       {"h.h", "#pragma comment(linker, \"/merge:a=b\")\n", false},
		"a path":                {"h.h", "#pragma comment(lib, \"..\\\\x.lib\")\n", false},
		"a second pragma":       {"h.h", "#pragma comment(lib, \"a.lib\") \\\n#pragma code_seg(\"x\")\n", false},
		"more on the line":      {"h.h", "#pragma comment(lib, \"a.lib\") int x;\n", false},
	} {
		t.Chdir(t.TempDir())
		if err := os.WriteFile(tc.file, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ScanTree("."); (err == nil) != tc.passes {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The preprocessed text holds the header's line again, and it passes there for the header only.
func TestThePreprocessedLibraryLineOfAHeaderPasses(t *testing.T) {
	const pragma = "#pragma comment(lib, \"winmm.lib\")\n"
	const marker = "#line 1 \"f.cpp\"\n"
	for name, tc := range map[string]struct {
		text   string
		passes bool
	}{
		"from the header": {marker + "#line 1 \"h.h\"\n" + pragma, true},
		"from the source": {marker + pragma, false},
	} {
		cfg := workspace(t, body, "#include \"h.h\"\nint f() { return 0; }\n")
		cfg.ObjFormat, cfg.Function.Flags = "coff", "/O2"
		if err := os.WriteFile("h.h", []byte(pragma), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Compile(context.Background(), cfg, expandingRunner{object: coffObject(), text: tc.text})
		var refused *RefusedError
		if got := errors.As(err, &refused); got == tc.passes || got && !strings.Contains(refused.Token, "#pragma comment") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
