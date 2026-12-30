package learn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyWhatMatchedSourcesDeclareIsLearned(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"a.cpp": "// 0x00401000 MATCH flags=-3 size=4\nextern char g_00402000;\nchar fn_00401000(short n)\n{\n  return g_00402000;\n}\n",
		"b.cpp": "// 0x00401010 OPEN flags=-3 size=4\nextern float g_00402004;\nfloat fn_00401010(void)\n{\n  return g_00402004;\n}\n",
		"c.h":   "struct shelf { int books; };\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	taught, changed := s.Teach("extern int g_00402000;\nextern int g_00402004;\nint fn_00401000(int);\nint fn_00401010(void);\n")
	want := "extern char g_00402000;\nextern int g_00402004;\nchar fn_00401000(short);\nint fn_00401010(void);\n"
	if !changed || taught != want {
		t.Fatalf("taught %q", taught)
	}
	header := s.Header()
	for _, text := range []string{"struct shelf", "int books", "char fn_00401000(short n)"} {
		if !strings.Contains(header, text) {
			t.Errorf("no %q in\n%s", text, header)
		}
	}
	if strings.Contains(header, "fn_00401010") {
		t.Errorf("an open source was learned from:\n%s", header)
	}
}
