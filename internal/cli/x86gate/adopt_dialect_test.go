package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// adoptUnder adopts three functions under a compiler profile: leaf, which is matched already, top, which is open and
// found in the target, and len, which calls strlen and is not found. It returns what was written: the sources of the
// run by name, and its list of all of them.
func adoptUnder(t *testing.T, compiler, flags string) (map[string]string, string) {
	t.Helper()
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x40)
	copy(code[0x10:], []byte{0xe8, 0x1b, 0, 0, 0, 0x40, 0xc3}) // 0x401010: call 0x401030; inc eax; ret
	copy(code[0x30:], []byte{0xb8, 0x7b, 0, 0, 0, 0xc3})       // 0x401030: mov eax,123; ret
	for name, text := range map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401010,0x00401017,7,program\n0x00401030,0x00401036,6,program\n",
		"have.toml":     "[[function]]\nname = \"x_00401030\"\nsource = \"src/x_00401030.cpp\"\naddress = \"0x00401030\"\nsize = 6\nflags = \"/O2\"\n",
		"other/t.h":     "int __cdecl top(void);\nint __cdecl leaf(void);\nint __cdecl len(char *s);\n",
		"other/top.c":   "int __cdecl top(void)\n{\n  int i;\n  i = leaf();\nLAB_00401015:\n  return i + 1;\n}\n",
		"other/leaf.c":  "int __cdecl leaf(void)\n{\n  return 0x7b;\n}\n",
		"other/len.c":   "int __cdecl len(char *s)\n{\n  return (bool)strlen(s);\n}\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"adopt", "--target", "T.EXE", "--table", "functions.csv", "--functions", "have.toml", "--from", "other",
		"--types", "other/t.h", "--flags", flags, "--out", "out"}
	if compiler != "" {
		args = append(args, "--compiler", compiler)
	}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, callStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	entries, err := os.ReadDir(filepath.Join("out", "src"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join("out", "src", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(b)
	}
	list, err := os.ReadFile(filepath.Join("out", "all.toml"))
	if err != nil {
		t.Fatal(err)
	}
	return files, string(list)
}

// Under a compiler that needs telling, adopt asks for the string instructions of a source that calls a string
// function, as draft does, and only of that source.
func TestAdoptUnderMSCAsksForTheStringInstructions(t *testing.T) {
	files, list := adoptUnder(t, "msc-6.0-386", "/G3 /Os /Oe")
	withString := 0
	for name, text := range files {
		oi := strings.Contains(strings.SplitN(text, "\n", 2)[0], " /Oi ")
		calls := strings.Contains(text, "#include <string.h>")
		if calls {
			withString++
		}
		if calls != oi {
			t.Errorf("%s: string function %v, /Oi %v:\n%s", name, calls, oi, text)
		}
	}
	// the cast to bool the other project wrote is spelled as the compiler has it, which has no bool
	if got := files["x_e0000000.cpp"]; !strings.Contains(got, "return !!strlen(s);") || strings.Contains(got, "(bool)") {
		t.Errorf("the cast in a compiler without bool:\n%s", got)
	}
	if withString == 0 || !strings.Contains(list, `flags = "/G3 /Os /Oe /Oi"`) || !strings.Contains(list, `flags = "/G3 /Os /Oe"`) {
		t.Errorf("%d sources call a string function, list:\n%s", withString, list)
	}
}

// A compiler that takes the string functions as they are, and no compiler named at all, get what adopt always wrote.
func TestAdoptUnderMSVCAndUnderNoCompilerAddsNothing(t *testing.T) {
	for _, compiler := range []string{"msvc-6.0-8966", ""} {
		files, list := adoptUnder(t, compiler, "/O2")
		if len(files) == 0 || !strings.Contains(list, `flags = "/O2"`) || strings.Contains(list, "/Oi") {
			t.Errorf("%q: %d sources, list:\n%s", compiler, len(files), list)
		}
		for name, text := range files {
			if !strings.HasSuffix(name, ".cpp") || strings.Contains(text, "/Oi") {
				t.Errorf("%q: %s:\n%s", compiler, name, text)
			}
		}
		if got := files["x_e0000000.cpp"]; !strings.Contains(got, "return (bool)strlen(s);") || strings.Contains(got, "!!") {
			t.Errorf("%q: the cast in a compiler with bool:\n%s", compiler, got)
		}
	}
}

// A compiler that builds C differently has the sources it is to find written as C too, under the extension that says
// so.
func TestAdoptUnderBorlandWritesTheCSourcesAsC(t *testing.T) {
	files, list := adoptUnder(t, "borland-4.02", "-3")
	var c, cpp int
	for name := range files {
		switch {
		case strings.HasSuffix(name, ".c"):
			c++
			if strings.Contains(list, `"src/`+name+`"`) {
				t.Errorf("%s is in the whole list, which holds the source as it came:\n%s", name, list)
			}
		case strings.HasSuffix(name, ".cpp"):
			cpp++
		}
	}
	if c == 0 || cpp == 0 {
		t.Errorf("%d C and %d C++ sources", c, cpp)
	}
}
