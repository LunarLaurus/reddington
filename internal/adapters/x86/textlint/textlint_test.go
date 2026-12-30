package textlint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var space = Range{Low: 0x410000, High: 0x4e0000}

func refused(t *testing.T, text, word string) {
	t.Helper()
	for _, f := range Text(text, space) {
		if strings.Contains(f.What, word) {
			return
		}
	}
	t.Errorf("%q is not refused for %q: %v", text, word, Text(text, space))
}

func TestForcedCodeIsRefused(t *testing.T) {
	for _, text := range []string{"void f() { asm mov eax,1; }", "void f() { __asm { nop } }", "void f() { __emit__(0x90); }"} {
		refused(t, text, "inline assembly")
	}
	refused(t, "int f() { return _EAX; }", "register")
	refused(t, "#pragma codeseg X\n", "#pragma")
	refused(t, "int f() { return *(int*)0x00491488; }", "fixed address")
	refused(t, "int f() { return *(int*)4789384; }", "fixed address")
	refused(t, "unsigned char c[] = { 0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3 };", "machine code")
	refused(t, "void f() { ((void (*)())g_data)(); }", "called as a function")
}

func TestHiddenEmitIsRefused(t *testing.T) {
	refused(t, "#define P(a,b) a##b\nvoid f() { P(__em,it__)(0x90); }", "##")
	refused(t, "void f() { __em\\\nit__(0x90); }", "inline assembly")
	refused(t, "void f() { __em\\\r\nit__(0x90); }", "inline assembly")
	refused(t, "// a comment \\\nvoid f() { __emit__(0x90); }", "inline assembly")
	refused(t, "#define Z (__emit__)\nvoid f() { Z(0x90); }", "inline assembly")
	refused(t, "#define A(x,y) x y\nvoid f() { A(asm,nop); }", "inline assembly")
	for _, flags := range []string{"-3 -DZ=__emit__", "-3 -UX", "-3 -Iother", "-3 /DZ=__emit__", "-3 @more"} {
		refused(t, "// 0x0041db1d MATCH flags="+flags+" size=7\nchar f() { return 0; }", "the switch")
	}
	for _, flags := range []string{"-3 -r- -O1 -Ov", "-3 -r- -k- -O -Ov", "-3 -r-", "-3", "-3 -O1 -r-", "-3 -O1"} {
		if got := Text("// 0x0041db1d MATCH flags="+flags+" size=7\nchar f() { return 0; }", space); len(got) != 0 {
			t.Errorf("%s: %v", flags, got)
		}
	}
}

func TestPlainCodePasses(t *testing.T) {
	text := "// asm and 0x00491488 in a comment are fine\n" +
		"/* __emit__ */ extern int g_00491488; extern void fn_0041783b(int);\n" +
		"static unsigned char sFrames[8] = { 0, 1, 2, 3, 3, 2, 1, 0 };\n" +
		"char* t = \"asm mov eax, 0x00491488\";\n" +
		"int f(int a) { fType = 'AndG'; if (a == 0x10000) fn_0041783b(a); return g_00491488 + (short)(a); }"
	if got := Text(text, space); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestLineNumbersAndOctal(t *testing.T) {
	if got := Text("int a;\n/* x\n y */\nvoid f() { asm nop; }", space); len(got) == 0 || got[0].Line != 4 {
		t.Errorf("%v", got)
	}
	if got := Text("static int k = 02221108;", space); len(got) != 1 || got[0].What != "no number of C: 02221108" {
		t.Errorf("%v", got)
	}
	if got := Text("static int k = 02221107;", space); len(got) != 0 {
		t.Errorf("%v", got)
	}
	refused(t, "int f() { return *(int*)020355035; }", "fixed address")
}

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestIncludedFilesAreRead(t *testing.T) {
	for line, word := range map[string]string{
		"#include <.evil.inc>": "inline assembly", `#include ".EVIL.INC"`: "inline assembly", "#include NAME": "plain file name",
		`#include "C:\\x.h"`: "from outside", "#include <../../nowhere.h>": "from outside",
	} {
		// A name that starts with a dot is not read for itself, so only the #include can reach it.
		root := tree(t, map[string]string{"src/.evil.inc": "#define Z __emit__\n", "src/a.cpp": line + "\n"})
		got, err := Tree(Options{Root: root, Addresses: space})
		if err != nil || !strings.Contains(strings.Join(got.Problems, "\n"), word) {
			t.Errorf("%s: %v %v", line, got.Problems, err)
		}
	}
	root := tree(t, map[string]string{"src/a.cpp": "#include <windows.h>\n#include <math.h>\n"})
	if got, err := Tree(Options{Root: root, Addresses: space}); err != nil || len(got.Problems) != 0 || got.Files != 1 {
		t.Errorf("%+v %v", got, err)
	}
}

func TestAnIncludeThatLeavesTheProjectIsRefusedAndNotRead(t *testing.T) {
	files := map[string]string{"src/a.cpp": "#include \"../../outside.h\"\n", "include/b.h": "int b;\n"}
	root := tree(t, files)
	// The file exists, one level above the project: finding it must not make it part of the project.
	if err := os.WriteFile(filepath.Join(root, "..", "outside.h"), []byte("#define Z __emit__\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Tree(Options{Root: root, Addresses: space})
	text := strings.Join(got.Problems, "\n")
	if err != nil || !strings.Contains(text, "from outside") || strings.Contains(text, "inline assembly") {
		t.Errorf("%v %v", got.Problems, err)
	}
}

const functionsCSV = "address,class,name_from,detail\n" +
	"0x0041d2bd,cGadget,type record,\n" +
	"0x0041e359,cGadget,type record,\n" +
	"0x0044bce0,cMultiplier,type record,\"destructor, inline or made by the compiler\"\n"

func TestSlotsInHeadersAgreeWithTheTable(t *testing.T) {
	header := func(address string) map[string]string {
		return map[string]string{
			"include/g.h":          "class cGadget\n{\n    virtual char HasState();    //  9 0x" + address + "\n};\n",
			"tables/vtables.csv":   "class,part,slot,function\ncGadget,0,9,0x0041db1d\n",
			"tables/functions.csv": functionsCSV,
		}
	}
	got, err := Tree(Options{Root: tree(t, header("0041db1d")), Addresses: space})
	if err != nil || len(got.Problems) != 0 {
		t.Errorf("%v %v", got.Problems, err)
	}
	got, err = Tree(Options{Root: tree(t, header("0041db32")), Addresses: space})
	if err != nil || len(got.Problems) != 1 || !strings.Contains(got.Problems[0], "slot 9 of cGadget is 0x0041db1d") {
		t.Errorf("%v %v", got.Problems, err)
	}
}

func TestLinkNames(t *testing.T) {
	const good = "0x0041d2bd @cGadget@$bdtr$qv\n"
	for lines, want := range map[string]string{
		good + "# note\n":                       "",
		good + "0x0041d2bd @cGadget@Other$qv\n": "already has the name",
		good + "0x0041e359 @cGadget@$bdtr$qv\n": "twice",
		"0x0041d2be @x$qv\n":                    "neither a function",
		"0x0041d2bd @cOther@$bdtr$qv\n":         "is that of cGadget",
		"41d2bd\n":                              "must be",
		"0x0044bce0 @cMultiplier@$bdtr$qv\n":    "the compiler makes that destructor",
	} {
		root := tree(t, map[string]string{"src/a.cpp": "int a;\n", "config/link_names.txt": lines,
			"tables/functions.csv": functionsCSV, "tables/globals.csv": "address\n"})
		got, err := Tree(Options{Root: root, Addresses: space})
		text := strings.Join(got.Problems, "\n")
		if err != nil || (want == "" && text != "") || !strings.Contains(text, want) {
			t.Errorf("%q: %q %v, want %q", lines, text, err, want)
		}
	}
}
