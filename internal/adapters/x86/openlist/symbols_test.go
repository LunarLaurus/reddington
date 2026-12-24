package openlist

import (
	"testing"

	"reddington/internal/adapters/x86/mapsym"
)

func TestStartsFromSymbolsKeepsPublicsOfCodeSegmentsOnly(t *testing.T) {
	syms := []mapsym.Symbol{
		{Segment: 1, Offset: 0x20, Name: "_B"},
		{Segment: 1, Offset: 0x10, Name: "_A"},
		{Segment: 1, Offset: 0x10, Name: "_AAlias"},
		{Segment: 2, Offset: 0x00, Name: "_Global"},
		{Segment: 3, Offset: 0x04, Name: "_Far"},
	}
	code := func(seg uint16) bool { return seg == 1 || seg == 3 }
	starts, names := StartsFromSymbols(syms, code)
	if len(starts) != 3 || starts[0] != (Start{Address: seg(1, 0x10), Program: true, Segmented: true}) ||
		starts[1].Address != seg(1, 0x20) || starts[2].Address != seg(3, 4) {
		t.Fatalf("starts = %+v", starts)
	}
	// Two names at one address: the first in file order is the one the list uses; a data symbol has no entry.
	if names[seg(1, 0x10)] != "_AAlias" && names[seg(1, 0x10)] != "_A" {
		t.Fatalf("names = %v", names)
	}
	if names[seg(1, 0x10)] != "_A" {
		t.Errorf("the name at 1:0010 is %q, want the first in file order", names[seg(1, 0x10)])
	}
	if _, ok := names[seg(2, 0)]; ok {
		t.Error("a symbol of a data segment was kept")
	}
}
