package x86gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// callStub compiles "return fn_X();" to a call of the function that the source names.
type callStub struct{}

var (
	ownName  = regexp.MustCompile(`int (fn_[0-9a-f]{8})\(void\)\n\{`)
	itsCall  = regexp.MustCompile(`(fn_[0-9a-f]{8})\(\) \+ 1`)
	inside   = regexp.MustCompile(`namespace (v\d+)`)
	theTwoOf = func(re *regexp.Regexp, s string) string {
		if m := re.FindStringSubmatch(s); m != nil {
			return m[1]
		}
		return ""
	}
)

func (callStub) Run(_ context.Context, program string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", program, args); done {
		return out, nil
	}
	src, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return nil, err
	}
	name := "?" + theTwoOf(ownName, string(src)) + "@"
	if s := theTwoOf(inside, string(src)); s != "" {
		name += s + "@"
	}
	f := x86fixture.Func{Name: name + "@YAHXZ", Code: []byte{0xe8, 0, 0, 0, 0, 0x40, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "?" + theTwoOf(itsCall, string(src)) + "@@YAHXZ", Rel: true}}}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "/Fo"); ok {
			return nil, os.WriteFile(p, x86fixture.COFF([]x86fixture.Func{f}), 0o600)
		}
	}
	return nil, errors.New("no /Fo argument")
}

func TestPortGivesASourceItsNewAddresses(t *testing.T) {
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x60)
	copy(code[0x10:], []byte{0xe8, 0x2b, 0, 0, 0, 0x40, 0xc3}) // 0x401010: call 0x401040; inc eax; ret
	copy(code[0x20:], []byte{0xe8, 0x1b, 0, 0, 0, 0x48, 0xc3}) // 0x401020: the same but dec
	copy(code[0x40:], []byte{0x33, 0xc0, 0xc3})
	source := "// 0x10001000 MATCH flags=/O2 size=7\nint fn_10005000(void);\n\nint fn_10001000(void)\n{\n    return fn_10005000() + 1;\n}\n"
	for name, text := range map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401010,0x00401017,7,program\n0x00401020,0x00401027,7,program\n0x00401040,0x00401043,3,program\n",
		"have.toml":     "[[function]]\nname = \"x_00401040\"\nsource = \"src/x_00401040.cpp\"\naddress = \"0x00401040\"\nsize = 3\nflags = \"/O2\"\n",
		"other/.reddington/functions.toml": "[[function]]\nname = \"o_10001000\"\nsource = \"src/o_10001000.cpp\"\naddress = \"0x10001000\"\nsize = 7\n" +
			"flags = \"/O2\"\nsymbol = \"fn_10001000\"\n",
		"other/src/o_10001000.cpp": source,
	} {
		if i := strings.LastIndexByte(name, '/'); i > 0 {
			if err := os.MkdirAll(name[:i], 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"port", "--target", "T.EXE", "--functions", "have.toml", "--compiler-dir", "cc", "--obj-format", "coff", "--table", "functions.csv",
		"--out", "out", "--solved", "other/.reddington/functions.toml"}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, callStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if want := "1 sources tried on 2 functions: 1 SAME\n"; !strings.Contains(stdout.String(), want) ||
		!strings.Contains(stdout.String(), "x_00401010 0x00401010 7 SAME 7 bytes at 0x00401010 (resolved 1, masked 0); from o_10001000\n") {
		t.Errorf("printed\n%s", stdout.String())
	}
	got, err := os.ReadFile("out/accepted/x_00401010.cpp")
	want := "// 0x00401010 MATCH flags=/O2 size=7\nint fn_00401040(void);\n\nint fn_00401010(void)\n{\n    return fn_00401040() + 1;\n}\n"
	if err != nil || string(got) != want {
		t.Errorf("ported (%v):\n%s", err, got)
	}
	if _, err := os.Stat("out/accepted/x_00401020.cpp"); err == nil {
		t.Error("a function with another instruction was accepted")
	}
	args[len(args)-3] = "out2"
	if c := run(args[:len(args)-2], &stdout, &stderr, callStub{}); c != 3 {
		t.Errorf("without --solved: exit %d, want 3", c)
	}
}

func TestPortTakesADonorThatHasAGuessedName(t *testing.T) {
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x60)
	copy(code[0x10:], []byte{0xe8, 0x2b, 0, 0, 0, 0x40, 0xc3}) // 0x401010: call 0x401040; inc eax; ret
	files := map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401010,0x00401017,7,program\n0x00401040,0x00401043,3,program\n",
		"have.toml":     "[[function]]\nname = \"x_00401040\"\nsource = \"src/x_00401040.cpp\"\naddress = \"0x00401040\"\nsize = 3\nflags = \"/O2\"\n",
		"other/f.toml":  "[[function]]\nname = \"o\"\nsource = \"o.cpp\"\naddress = \"0x10001000\"\nsize = 7\nflags = \"/O2\"\nsymbol = \"Bump\"\n",
		"other/o.cpp":   "int fn_10005000(void);\n\n// fn_10001000 (src: GUESS, low)\nint Bump(void)\n{\n    return fn_10005000() + 1;\n}\n",
	}
	for name, text := range files {
		if i := strings.LastIndexByte(name, '/'); i > 0 {
			if err := os.MkdirAll(name[:i], 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	args := []string{"port", "--target", "T.EXE", "--functions", "have.toml", "--compiler-dir", "cc", "--obj-format", "coff",
		"--table", "functions.csv", "--out", "out", "--solved", "other/f.toml"}
	if c := run(args, &stdout, &stderr, callStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, err := os.ReadFile("out/accepted/x_00401010.cpp")
	if err != nil || strings.Contains(string(got), "Bump") || !strings.Contains(string(got), "fn_00401010(void)") {
		t.Errorf("ported (%v):\n%s\n%s", err, got, stdout.String())
	}
}

// countStub is callStub of a compiler that writes inc only below a declaration or a header, and dec without one.
type countStub struct{}

var ownSpace = regexp.MustCompile(`(?s)namespace (v\d+) \{\n(.*?)\n\}\n+\}`)

func (countStub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	src, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return nil, err
	}
	one := func(space, text string) x86fixture.Func {
		step := byte(0x48)
		if strings.Contains(text, "probe0") || strings.Contains(string(src), "#include <stdlib.h>") {
			step = 0x40
		}
		return x86fixture.Func{Name: "?" + theTwoOf(ownName, text) + space + "@@YAHXZ", Code: []byte{0xe8, 0, 0, 0, 0, step, 0xc3},
			Refs: []x86fixture.Ref{{Offset: 1, Symbol: "?" + theTwoOf(itsCall, text) + "@@YAHXZ", Rel: true}}}
	}
	var funcs []x86fixture.Func
	for _, m := range ownSpace.FindAllStringSubmatch(string(src), -1) {
		funcs = append(funcs, one("@"+m[1], m[2]))
	}
	if len(funcs) == 0 {
		funcs = append(funcs, one("", string(src)))
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "/Fo"); ok {
			return nil, os.WriteFile(p, x86fixture.COFF(funcs), 0o600)
		}
	}
	return nil, errors.New("no /Fo argument")
}

func TestPortFindsWhatASourceBecomesBelowItsHeaders(t *testing.T) {
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x60)
	copy(code[0x10:], []byte{0xe8, 0x2b, 0, 0, 0, 0x40, 0xc3}) // 0x401010: call 0x401040; inc eax; ret
	copy(code[0x40:], []byte{0x33, 0xc0, 0xc3})
	files := map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401010,0x00401017,7,program\n0x00401040,0x00401043,3,program\n",
		"have.toml":     "[[function]]\nname = \"x_00401040\"\nsource = \"src/x_00401040.cpp\"\naddress = \"0x00401040\"\nsize = 3\nflags = \"/O2\"\n",
		"other/f.toml":  "[[function]]\nname = \"o\"\nsource = \"o.cpp\"\naddress = \"0x10001000\"\nsize = 7\nflags = \"/O2\"\nsymbol = \"fn_10001000\"\n",
		"other/o.cpp":   "int fn_10005000(void);\n\nint fn_10001000(void)\n{\n    return fn_10005000() + 1;\n}\n",
	}
	for _, f := range []string{"CL.EXE", "c1.dll", "c1xx.dll", "c2.exe", "mspdb50.dll"} {
		files["cc/BIN/"+f] = ""
	}
	for name, text := range files {
		if i := strings.LastIndexByte(name, '/'); i > 0 {
			if err := os.MkdirAll(name[:i], 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if c := run([]string{"port", "--target", "T.EXE", "--functions", "have.toml", "--compiler-dir", "cc", "--compiler", "msvc-5.0-sp3", "--table", "functions.csv",
		"--out", "out", "--solved", "other/f.toml"}, &stdout, &stderr, countStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, err := os.ReadFile("out/accepted/x_00401010.cpp")
	if err != nil || !strings.Contains(string(got), "#include <stdlib.h>\n") || strings.Contains(string(got), "probe") {
		t.Errorf("ported (%v):\n%s\n%s", err, got, stdout.String())
	}
}

// A repository that holds several programs may list a program's sources from the repository root, so that they share
// headers. The list lies in other/ and names its source other/o.cpp: below the list's folder that is other/other/o.cpp,
// which does not exist, so port looks for other/o.cpp from the working directory.
func TestPortFindsAListedSourceFromTheWorkingDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x60)
	copy(code[0x10:], []byte{0xe8, 0x2b, 0, 0, 0, 0x40, 0xc3})
	copy(code[0x40:], []byte{0x33, 0xc0, 0xc3})
	files := map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401010,0x00401017,7,program\n0x00401040,0x00401043,3,program\n",
		"have.toml":     "[[function]]\nname = \"x_00401040\"\nsource = \"src/x_00401040.cpp\"\naddress = \"0x00401040\"\nsize = 3\nflags = \"/O2\"\n",
		"other/f.toml": "[[function]]\nname = \"o\"\nsource = \"other/o.cpp\"\naddress = \"0x10001000\"\nsize = 7\nflags = \"/O2\"\n" +
			"symbol = \"fn_10001000\"\n",
		"other/o.cpp": "int fn_10005000(void);\n\nint fn_10001000(void)\n{\n    return fn_10005000() + 1;\n}\n",
	}
	for _, f := range []string{"CL.EXE", "c1.dll", "c1xx.dll", "c2.exe", "mspdb50.dll"} {
		files["cc/BIN/"+f] = ""
	}
	for name, text := range files {
		if i := strings.LastIndexByte(name, '/'); i > 0 {
			if err := os.MkdirAll(name[:i], 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"port", "--target", "T.EXE", "--functions", "have.toml", "--compiler-dir", "cc", "--compiler", "msvc-5.0-sp3",
		"--table", "functions.csv", "--out", "out", "--solved", "other/f.toml"}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, countStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if _, err := os.Stat("out/accepted/x_00401010.cpp"); err != nil {
		t.Errorf("the source found from the working directory was not ported: %v\n%s", err, stdout.String())
	}
	// A source that is in neither place is still a failure, not a silent skip.
	if err := os.Remove("other/o.cpp"); err != nil {
		t.Fatal(err)
	}
	args[len(args)-3] = "out2"
	if c := run(args, &stdout, &stderr, countStub{}); c == 0 {
		t.Errorf("a source in neither place: exit 0, want a failure")
	}
}
