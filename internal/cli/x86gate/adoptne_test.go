package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	fx "reddington/internal/adapters/x86/x86fixture"
)

func TestAdoptDraftsTheFunctionsThatHaveNoSource(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	exe := fx.NE([]fx.NESegment{{Code: true, Data: make([]byte, 0x20)}, {Data: make([]byte, 0x40)}}, nil, nil, nil)
	exe[0x40+0x0e] = 2 // the automatic data segment
	files := map[string][]byte{
		"G.EXE": exe,
		"G.SYM": fx.MapSym([]fx.SymSegment{
			{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_Done": 0, "_Todo": 0x10}},
			{Number: 2, Name: "_DATA", Symbols: map[string]uint16{"_total": 0x10}},
		}),
		"src/Done.c": []byte("// 1:0000 MATCH flags=/Ox size=4\n"),
		"c/Done.c":   []byte("// 1:0000\n\nvoid __cdecl16far Done(void)\n\n{\n}\n"),
		"c/Todo.c":   []byte("// 1:0010\n\nvoid __cdecl16far Todo(void)\n\n{\n  DAT_1008_0010 = 0;\n  Done();\n  SETTHING(1);\n}\n"),
		"h/SYS.H":    []byte("BOOL WINAPI SetThing(int);\n"),
	}
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	c := run([]string{"adopt", "--target", "G.EXE", "--symbols", "G.SYM", "--from", "c", "--flags", "/AM /G2 /Ox /Gs", "--source-dir", "src", "--out", "drafts", "--system-header", "h/SYS.H"},
		&stdout, &stderr, gate.ExecRunner{})
	if c != 0 || !strings.Contains(stdout.String(), "adopt: 1 drafts written, 1 with a source already") {
		t.Fatalf("exit %d, %q %q", c, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "drafts", "Todo.c"))
	want := "// 1:0010 OPEN flags=/AM /G2 /Ox /Gs\n#include \"sys.h\"\nextern int total;\nextern void __far Done();\n\n" +
		"void __far Todo(void)\n\n{\n  total = 0;\n  Done();\n  SetThing(1);\n}\n"
	if err != nil || string(got) != want {
		t.Errorf("%v\n%q", err, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "drafts", "sys.h")); err != nil {
		t.Error("the header the draft includes is not beside it")
	}
	if _, err := os.Stat(filepath.Join(dir, "drafts", "Done.c")); err == nil {
		t.Error("a function with a source was drafted again")
	}
}
