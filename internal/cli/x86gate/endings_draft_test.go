package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/lift"
)

func TestADraftWithAJumpToTheNextInstructionIsAlsoTriedWithDeadCode(t *testing.T) {
	text := "int f(int a)\n{\n    return a;\n}\n"
	got := withEndings([]string{text}, lift.DialectFor("borland-4.02"), []byte{0x8b, 0xc0, 0xeb, 0x00, 0xc3})
	if len(got) < 2 || got[0] != text || !strings.Contains(got[1], "return a; goto dead0; dead0:;") {
		t.Fatalf("%q", got)
	}
	if got := withEndings([]string{text}, lift.DialectFor("borland-4.02"), []byte{0x8b, 0xc0, 0xc3}); len(got) != 1 {
		t.Errorf("code without the jump: %q", got)
	}
	if got := withEndings([]string{text}, lift.DialectFor("msc-6.0-386"), []byte{0xeb, 0x00}); len(got) != 1 {
		t.Errorf("a compiler without the habit: %q", got)
	}
}

func TestABorlandFunctionWithoutAFrameIsDraftedWithoutOne(t *testing.T) {
	for _, c := range []struct {
		compiler, want string
		code           []byte
	}{
		{"borland-4.02", "-3 -k-", []byte{0x83, 0x3d}},
		{"borland-4.02", "-3", []byte{0x55, 0x8b}},
		{"borland-4.02", "-3", []byte{0xc8, 0x04}},
		{"msc-6.0-386", "-3", []byte{0x83, 0x3d}},
	} {
		if got := withoutFrame("-3", lift.DialectFor(c.compiler), c.code); got != c.want {
			t.Errorf("%s % x: %q", c.compiler, c.code, got)
		}
	}
}
