package main

import (
	"errors"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestASourceIsKeptOnlyWhenEveryFunctionItHoldsIsSame(t *testing.T) {
	res := func(src string, same bool, masked int, err error) gate.Result {
		return gate.Result{Function: gate.Function{Source: src}, Verdict: gate.Verdict{Same: same, Masked: masked}, Err: err}
	}
	got := sameSources([]gate.Result{
		res("a.cpp", true, 0, nil), res("a.cpp", true, 0, nil), // the start-up and exit functions of one file
		res("b.cpp", true, 0, nil), res("b.cpp", false, 0, nil), // its exit function differs
		res("c.cpp", true, 2, nil), // masked bytes are not kept
		res("d.cpp", true, 0, nil), res("d.cpp", true, 0, errors.New("compile failed")),
	})
	if !got["a.cpp"] || got["b.cpp"] || got["c.cpp"] || got["d.cpp"] || len(got) != 1 {
		t.Errorf("sameSources = %v; want only a.cpp", got)
	}
}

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
