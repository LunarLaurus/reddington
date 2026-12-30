package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestAdoptWritesSourcesAndFindsTheirFunctions(t *testing.T) {
	t.Chdir(t.TempDir())
	code := bytes.Repeat([]byte{0x90}, 0x60)
	copy(code[0x10:], []byte{0xe8, 0x1b, 0, 0, 0, 0x40, 0xc3}) // 0x401010: call 0x401030; inc eax; ret
	copy(code[0x30:], []byte{0xb8, 0x7b, 0, 0, 0, 0xc3})       // 0x401030: mov eax,123; ret
	for name, text := range map[string]string{
		"T.EXE":         string(x86fixture.PE(0x400000, code)),
		"functions.csv": "address,end,size,kind\n0x00401010,0x00401017,7,program\n0x00401030,0x00401036,6,program\n",
		"have.toml":     "[[function]]\nname = \"x_00401030\"\nsource = \"src/x_00401030.cpp\"\naddress = \"0x00401030\"\nsize = 6\nflags = \"/O2\"\n",
		"other/t.h":     "int __cdecl top(void);\nint __cdecl leaf(void);\n",
		"other/a/top.c": "int __cdecl top(void)\n{\n  int i;\n  i = leaf();\nLAB_00401015:\n  return i + 1;\n}\n",
		"other/leaf.c":  "int __cdecl leaf(void)\n{\n  return 0x7b;\n}\n",
		"other/bad.c":   "int __cdecl bad(int a)\n{\n  return CONCAT44(a,1);\n}\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"adopt", "--target", "T.EXE", "--table", "functions.csv", "--functions", "have.toml", "--from", "other", "--types", "other/t.h", "--flags", "/O2", "--out", "out"}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, callStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if want := "3 functions read, 2 sources written, 2 found in the target, 1 of them open; 0 globals found\n"; !strings.HasSuffix(stdout.String(), want) {
		t.Errorf("printed %q, want %q at the end", stdout.String(), want)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("out", name)) //nolint:gosec // G304: a file of the test
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := read("src/x_00401010.cpp"); !strings.HasPrefix(s, "// 0x00401010 OPEN flags=/O2 size=7\n") || !strings.Contains(s, "fn_00401030()") {
		t.Errorf("the source:\n%s", s)
	}
	if s := read("src/x_00401010_1.cpp"); !strings.Contains(s, "return") {
		t.Errorf("another form:\n%s", s)
	}
	if s := read("functions.toml"); !strings.Contains(s, "x_00401010") || strings.Contains(s, "x_00401030") {
		t.Errorf("the open list:\n%s", s)
	}
	top := symbolRow("x_00401010", "fn_00401010", "src/x_00401010.cpp", 0x401010, 7, "/O2") +
		symbolRow("x_00401010_1", "fn_00401010", "src/x_00401010_1.cpp", 0x401010, 7, "/O2")
	golden(t, "adopt functions.toml", read("functions.toml"), top)
	golden(t, "adopt all.toml", read("all.toml"), top+symbolRow("x_00401030", "fn_00401030", "src/x_00401030.cpp", 0x401030, 6, "/O2"))
	if s := read("all.toml"); !strings.Contains(s, "x_00401010") || !strings.Contains(s, "x_00401030") {
		t.Errorf("the whole list:\n%s", s)
	}
	if s := read("refused.csv"); !strings.Contains(s, "bad.c,") {
		t.Errorf("what was refused:\n%s", s)
	}
	stderr.Reset()
	if c := run(args, &stdout, &stderr, callStub{}); c == 0 || !strings.Contains(stderr.String(), "writes a new folder") {
		t.Errorf("a second run into the same folder: exit %d, %s", c, stderr.String())
	}
}
