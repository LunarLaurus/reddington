package x86gate

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/foreign"
)

func TestAProvenShapeSaysOnlyNarrowTypes(t *testing.T) {
	got := provenShape(foreign.Signature{Address: 0x401000, Convention: "__thiscall", Result: "char",
		Params: []string{"int2", "int"}})
	if want := "00401000\t__thiscall\t3\tchar;short,\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMatchedSourcesSayHowTheirFunctionsAreCalled(t *testing.T) {
	dir := t.TempDir()
	text := "// 0x00401000 MATCH flags=-3 size=4\nint __stdcall fn_00401000(int a, int b)\n{\n  return a + b;\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "a.cpp"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	known, err := declaredCalls([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if k := known[0x401000]; k.Stack != 2 || !k.Pops || k.Object {
		t.Fatalf("known %+v of %+v", k, known)
	}
}
