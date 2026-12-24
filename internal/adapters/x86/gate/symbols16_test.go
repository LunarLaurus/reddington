package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// A symbol map of a 16-bit program names its addresses as segment<<16 | offset (0x0001552a is 1:552a). Its check against the
// target reads the program's segments, as the PE check reads its sections.
func TestSymbolMapAddressesMustLieInTheSegmentsOfASixteenBitTarget(t *testing.T) {
	prog := x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: make([]byte, 0x40)}, {Data: make([]byte, 0x10)}}, nil, nil, nil)
	target := filepath.Join(t.TempDir(), "G.EXE")
	if err := os.WriteFile(target, prog, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSymbolsInImage(target, map[string]uint32{"_a": 1 << 16, "_b": 1<<16 | 0x3f, "_c": 2<<16 | 0x0f}); err != nil {
		t.Fatalf("addresses inside the segments refused: %v", err)
	}
	for name, addr := range map[string]uint32{"past the segment": 1<<16 | 0x40, "no such segment": 3 << 16, "a flat address": 0x401000,
		"segment zero": 0x10} {
		err := ValidateSymbolsInImage(target, map[string]uint32{"evil": addr})
		if err == nil || !strings.Contains(err.Error(), "evil") {
			t.Errorf("%s (%#x): err = %v", name, addr, err)
		}
	}
}

func TestSymbolMapOfANonProgramIsStillRefused(t *testing.T) {
	target := filepath.Join(t.TempDir(), "X.EXE")
	if err := os.WriteFile(target, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSymbolsInImage(target, map[string]uint32{"a": 0x401000}); err == nil {
		t.Fatal("a file that is neither kind of program was accepted")
	}
}
