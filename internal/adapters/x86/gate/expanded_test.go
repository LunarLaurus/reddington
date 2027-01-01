package gate

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// expandingRunner writes the fixed object and gives the text a preprocessor would: the marker for f.cpp and text.
type expandingRunner struct {
	object []byte
	text   string
}

func (r expandingRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	for _, a := range args {
		if a == "/E" {
			return []byte(r.text), nil
		}
	}
	stub := &stubRunner{object: r.object}
	return stub.Run(ctx, name, args)
}

// The compiler reads what the preprocessor makes of a source, so a forbidden word built there refuses the compile.
func TestExpandedSourceIsHeldToTheWordRules(t *testing.T) {
	const marker = "#line 1 \"f.cpp\"\n"
	for name, tc := range map[string]struct{ source, text, want string }{
		"pasted __asm": {"#define J(a,b) a##b\nint f() { J(__as,m) nop }\n",
			marker + "\nint f() { __asm nop }\n", `"__asm"`},
		"pasted naked": {"#define J(a,b) a##b\n__declspec(J(na,ked)) void f() {}\n",
			marker + "\n__declspec(naked) void f() {}\n", `"naked"`},
		"pasted _emit": {"#define J(a,b) a##b\nint f() { J(_em,it) 0x90 }\n",
			marker + "\nint f() { _emit 0x90 }\n", `"_emit"`},
		"keyword split over two lines": {"int f() { __as\\\nm nop }\n", marker + "int f() { __asm nop }\n", `"__asm"`},
		"no marker for the source":     {"int f() { return 0; }\n", "", "does not name the source"},
		"a file no scan reads": {"int f() { return 0; }\n",
			marker + "#line 1 \"x.dat\"\n__asm nop\n", `"__asm"`},
		"a pasted pragma":  {"int f() { return 0; }\n", marker + "#pragma code_seg(\"x\")\n", `"#pragma code_seg"`},
		"written as it is": {"int f() { return 0; }\n", marker + "int f() { return 0; }\n", ""},
	} {
		cfg := workspace(t, body, tc.source)
		cfg.ObjFormat, cfg.Function.Flags = "coff", "/O2"
		if err := os.WriteFile("x.dat", []byte("__asm nop\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Compile(context.Background(), cfg, expandingRunner{object: coffObject(), text: tc.text})
		var refused *RefusedError
		switch {
		case tc.want == "" && errors.As(err, &refused):
			t.Errorf("%s: refused: %v", name, err)
		case tc.want != "" && (!errors.As(err, &refused) || !strings.Contains(refused.Token, tc.want)):
			t.Errorf("%s: err = %v, want a refusal naming %s", name, err, tc.want)
		}
	}
}

// Borland's preprocessor is a program of its own, and starts every line with the file and line it came from.
func TestExpandedBorlandSourceIsHeldToTheWordRules(t *testing.T) {
	for text, refuses := range map[string]bool{"asm nop": true, "return 0;": false} {
		cfg := workspace(t, body, "int f() { J(__as,m) nop }\n")
		_, err := Compile(context.Background(), cfg, borlandExpander{text: text})
		var refused *RefusedError
		if got := errors.As(err, &refused); got != refuses {
			t.Errorf("%q: err = %v", text, err)
		}
	}
}

// borlandExpander writes the object, and for the preprocessor a text of one line.
type borlandExpander struct{ text string }

func (r borlandExpander) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if !strings.Contains(strings.ToLower(name), "cpp32") {
		stub := &stubRunner{object: omfWith(body)}
		return stub.Run(ctx, name, args)
	}
	for _, a := range args {
		if out, ok := strings.CutPrefix(a, "-o"); ok {
			return nil, os.WriteFile(out, []byte("f.cpp 1: int f() { "+r.text+" }\r\n"), 0o600)
		}
	}
	return nil, errors.New("no -o")
}

func coffObject() []byte { return x86fixture.COFF([]x86fixture.Func{{Name: "?f@@YAHXZ", Code: body}}) }

// BCC32 reads switches from a BCC32.CFG in the directory it runs in, which is the tree: past the allow list.
func TestABorlandConfigurationFileInTheTreeIsRefused(t *testing.T) {
	for _, name := range []string{"BCC32.CFG", "bcc32.cfg", "Bcc32.Cfg"} {
		workspace(t, body, "int f() { return 0; }\n")
		if err := os.WriteFile(name, []byte("-DHIT=1\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var refused *RefusedError
		if err := ScanTree("."); !errors.As(err, &refused) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A source may not say where its lines come from, nor take a file the scan does not read.
func TestScanRefusesLineDirectivesAndUnscannedIncludes(t *testing.T) {
	for _, src := range []string{
		"#line 7 \"windows.h\"\n", "# line 7\n", "#li\\\nne 7\n", "??=line 7\n", "%:line 7\n", "#/* c */line 7\n",
		"# 7 \"windows.h\"\n",
	} {
		if why := ScanSource([]byte(src)); why != "a #line directive" {
			t.Errorf("%q: %q", src, why)
		}
	}
	for _, src := range []string{
		"#include \"x.dat\"\n", "#include <x.dat>\n", "#include \"x\"\n", "#inc\\\nlude \"x.dat\"\n",
		"??=include \"x.dat\"\n", "#include \"x.h.\"\n",
	} {
		if why := ScanSource([]byte(src)); !strings.Contains(why, "does not read") {
			t.Errorf("%q: %q", src, why)
		}
	}
	for _, src := range []string{"#include <iostream>\n", "#include \"a/b.h\"\n", "int line; // line 7\n"} {
		if why := ScanSource([]byte(src)); why != "" {
			t.Errorf("%q: %q", src, why)
		}
	}
}
