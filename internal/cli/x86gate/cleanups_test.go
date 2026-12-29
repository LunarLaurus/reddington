package x86gate

import (
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestRoutinesGoBehindTheParentsBlockWithItsSymbol(t *testing.T) {
	heads := []string{"// 0x00402000 MATCH flags=/O2 size=8", "// SYMBOL: ?f@@YAHXZ|cleanup:0"}
	got := withRoutines("// 0x00401000 MATCH flags=/O2 size=10\n// words\nint f();", "?f@@YAHXZ", heads)
	want := "// 0x00401000 MATCH flags=/O2 size=10\n// SYMBOL: ?f@@YAHXZ\n// words\n\n" +
		"// 0x00402000 MATCH flags=/O2 size=8\n// SYMBOL: ?f@@YAHXZ|cleanup:0\nint f();"
	if got != want {
		t.Fatalf("got %q", got)
	}
	// The parent's header still reads: one size= in the first block, and both functions are declared.
	if size, found, err := gate.HeaderSize([]byte(got)); err != nil || !found || size != 10 {
		t.Errorf("size %d, found %v, error %v", size, found, err)
	}
	if n := len(gate.HeaderLines([]byte(got))); n != 2 {
		t.Errorf("%d headers, want 2", n)
	}
}

func TestRoutinesKeepTheLineEndsOfTheSource(t *testing.T) {
	got := withRoutines("// 0x00401000 MATCH size=10\r\n// SYMBOL: f\r\nint f();\r\n", "f", []string{"// x"})
	want := "// 0x00401000 MATCH size=10\r\n// SYMBOL: f\r\n\r\n// x\r\nint f();\r\n"
	if got != want {
		t.Fatalf("got %q", got)
	}
}
