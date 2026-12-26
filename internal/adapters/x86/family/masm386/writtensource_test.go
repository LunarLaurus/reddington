package masm386

import (
	"testing"

	"reddington/internal/adapters/x86/asmsrc"
)

// The asm command writes sources with asmsrc; the family's own check must not refuse what its sibling writes.
func TestTheSourceTheAsmCommandWritesIsAccepted(t *testing.T) {
	inside := func(a uint32) bool { return a >= 0x1000 && a < 0x3000 }
	for name, code := range map[string][]byte{
		"a call, a jump, a global and a local": {0xE8, 0xFB, 0x00, 0x00, 0x00, 0x72, 0x05, 0xA1, 0x00, 0x20, 0x00, 0x00,
			0x8B, 0x5D, 0xEC, 0xC3, 0x90, 0x90},
		"a byte and a word operand":        {0x8A, 0x45, 0x08, 0x66, 0x8B, 0x4D, 0x0C, 0xC3},
		"a scaled index":                   {0x8D, 0x0C, 0x49, 0xC3},
		"an extended precision load":       {0xDB, 0x2D, 0x00, 0x20, 0x00, 0x00, 0xC3},
		"a string move with a size prefix": {0xF3, 0xA5, 0xC3},
	} {
		src, err := asmsrc.Source(0x1000, code, inside)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := (Family{}).CheckSource("src/asm_00001000.asm", []byte(src)); err != nil {
			t.Errorf("%s: the written source is refused: %v\n%s", name, err, src)
		}
	}
}
