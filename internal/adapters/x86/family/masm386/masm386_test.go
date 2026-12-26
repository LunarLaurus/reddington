package masm386

import (
	"slices"
	"testing"
)

func TestArgsUseBackslashesAndKeepCase(t *testing.T) {
	got := Family{}.Args("C:", ".g/out.obj", "src/a.asm", "/", nil, nil)
	want := []string{"/Ml", `src\a.asm,.g\out.obj;`}
	if !slices.Equal(got, want) {
		t.Fatalf("args = %q, want %q", got, want)
	}
}

func TestDirectivesThatWriteOrMoveAreRefusedHoweverTheyAreSpaced(t *testing.T) {
	for _, bad := range []string{"x=1", "x = 1", "\tmov al, 1 ; ok\r\nx=2", "\talign 4", "\teven", "\tif 1", "\tifdef X", "\telse",
		"\tendif", "tbl\tdword 5", "\tdword 5", "L1: byte 1", "v\tqword 0", "\tmov al, ';'\r\ny=3"} {
		if err := (Family{}).CheckSource("src/a.asm", []byte("_f proc\r\n"+bad+"\r\n")); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestInstructionsThatMentionASizeOrAQuotedCharacterAreAccepted(t *testing.T) {
	good := "_f proc near\r\n\tmov eax, dword ptr [ebx]\r\n\tpush dword ptr [esi+4]\r\n\tmovzx eax, byte ptr [ecx]\r\n" +
		"\tmov al, '='\r\n\tcmp al, ';'\r\n\tmov bl, \"if\"\r\nL1:\tjmp L1 ; x = 1, align, dword 5\r\n\tret\r\n_f endp\r\n"
	if err := (Family{}).CheckSource("src/a.asm", []byte(good)); err != nil {
		t.Fatalf("clean source refused: %v", err)
	}
}

func TestOnlyTheCaseSwitchIsTaken(t *testing.T) {
	if err := (Family{}).CheckSwitches([]string{"/Ml"}); err != nil {
		t.Errorf("/Ml refused: %v", err)
	}
	for _, bad := range []string{"/Zi", "/Ml2", "/Mx", "/I.", "-Ml"} {
		if err := (Family{}).CheckSwitches([]string{"/Ml", bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	got := Family{}.Args("C:", "o.obj", "a.asm", "/", []string{"/Ml"}, nil)
	if want := []string{"/Ml", `a.asm,o.obj;`}; !slices.Equal(got, want) {
		t.Errorf("args = %q, want %q", got, want)
	}
}

func TestSourceMayOnlyStateInstructions(t *testing.T) {
	clean := "; db in a comment is fine\r\n\tdd\toffset L_00000010\r\n_f\tproc near\r\n\tadd eax,edx\r\n\tret\r\n_f\tendp\r\n"
	if err := (Family{}).CheckSource("src/a.asm", []byte(clean)); err != nil {
		t.Fatalf("clean source refused: %v", err)
	}
	for _, bad := range []string{"\tdb 0C3h", "\tdd offset a, 5", "\tdd offset a+90909090h", "\tDD 1", "x\tdq 0", "\tinclude other.inc", "\torg 10h", "\tb 4 dup (0)",
		"emit\tmacro x", "v\tequ <db 1>"} {
		if err := (Family{}).CheckSource("src/a.asm", []byte("_f proc\r\n"+bad+"\r\n")); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := (Family{}).CheckSource("src/a.inc", []byte(clean)); err == nil {
		t.Error("a file that is not .asm was accepted")
	}
}
