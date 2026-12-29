package masm16

import (
	"reflect"
	"testing"
)

// MASM and ML take "/" as the start of a switch, so paths go with backslashes.
func TestEachAssemblerHasItsOwnCommandLine(t *testing.T) {
	var old Family
	got := old.Args("c", "out.obj", "src/asm/a.asm", "/", []string{"/Mx"}, []string{"include"})
	if want := []string{"/Mx", `src\asm\a.asm,out.obj;`}; !reflect.DeepEqual(got, want) {
		t.Errorf("MASM 5.10 args %q, want %q", got, want)
	}
	var ml ML
	got = ml.Args("c", ".x86gate-1/out.obj", "src/asm/a.asm", "/", nil, []string{"include"})
	if want := []string{"/nologo", "/c", "/Cx", `/Fo.x86gate-1\out.obj`, `src\asm\a.asm`}; !reflect.DeepEqual(got, want) {
		t.Errorf("ML 6.15 args %q, want %q", got, want)
	}
	if !old.ShortNames() || ml.ShortNames() {
		t.Error("only MASM 5.10 needs 8.3 names")
	}
}

// A source states instructions only, as the 32-bit assembler's sources do.
func TestASourceThatWritesBytesIsRefused(t *testing.T) {
	ok := []byte(".CODE\nEXTRN _seed:WORD\nPUBLIC _f\n_f PROC FAR\n\tmov ax,_seed\n\tret\n_f ENDP\nEND\n")
	for _, f := range []interface{ CheckSource(string, []byte) error }{Family{}, ML{}} {
		if err := f.CheckSource("a.asm", ok); err != nil {
			t.Errorf("instructions refused: %v", err)
		}
		for _, bad := range []string{"\tdb 90h\n", "\torg 100h\n", "\tinclude x.inc\n", "B typedef byte\n"} {
			if f.CheckSource("a.asm", []byte(bad)) == nil {
				t.Errorf("%q allowed", bad)
			}
		}
		if f.CheckSource("a.c", []byte("\tret\n")) == nil {
			t.Error("a C source was taken")
		}
	}
}

func TestOnlyTheNameCaseSwitchIsAllowed(t *testing.T) {
	var old Family
	var ml ML
	if err := old.CheckSwitches([]string{"/Mx"}); err != nil {
		t.Errorf("/Mx refused: %v", err)
	}
	if err := ml.CheckSwitches([]string{"/Cx", "/Mx"}); err != nil {
		t.Errorf("/Cx or /Mx refused: %v", err)
	}
	if old.CheckSwitches([]string{"/Cx"}) == nil || ml.CheckSwitches([]string{"/Zm"}) == nil {
		t.Error("another switch was taken")
	}
}
