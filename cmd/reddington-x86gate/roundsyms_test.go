package main

import "testing"

func TestACandidatesSymbolsJoinTheMapUnlessTheyDisagreeWithIt(t *testing.T) {
	base := map[string]uint32{"@__InitExceptBlock": 0x47dacc}
	got, ok := withSymbols(base, map[string]uint32{"@Ant@$bctr$qv": 0x4102bb, "@__InitExceptBlock": 0x47dacc})
	if !ok || got["@Ant@$bctr$qv"] != 0x4102bb || got["@__InitExceptBlock"] != 0x47dacc || len(got) != 2 {
		t.Fatalf("withSymbols = %v, %v", got, ok)
	}
	if len(base) != 1 {
		t.Errorf("the base map was changed: %v", base)
	}
	if _, ok := withSymbols(base, map[string]uint32{"@__InitExceptBlock": 0x401000}); ok {
		t.Error("a candidate that places a known name elsewhere was taken")
	}
	if got, ok := withSymbols(nil, nil); !ok || len(got) != 0 {
		t.Errorf("nothing to add: %v, %v", got, ok)
	}
}
