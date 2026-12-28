package gate

import (
	"testing"

	"reddington/internal/adapters/x86/coff"
	"reddington/internal/adapters/x86/x86fixture"
)

// collectedFrom builds an object that holds one function per name, each inside the namespace of its number, and asks
// collect which of them are the spellings of symbol.
func collectedFrom(t *testing.T, symbol string, names ...string) []Variant {
	t.Helper()
	funcs := make([]x86fixture.Func, len(names))
	for i, name := range names {
		funcs[i] = x86fixture.Func{Name: name, Code: []byte{0x90, 0xc3}}
	}
	obj, err := coff.Parse(x86fixture.COFF(funcs))
	if err != nil {
		t.Fatal(err)
	}
	v := &Variants{Batch: 8}
	texts := []string{"", "", ""}
	out, err := v.collect(obj, Function{Symbol: symbol, Source: "a.cpp"}, texts, []int{1, 2}, []int{1, 1})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestADecoratedSymbolFindsItsSpellingsInsideTheirNamespaces(t *testing.T) {
	// The signature of a member changes with the namespace its class is in, so "?m@C@@QAEXXZ" is found by the name and
	// the scopes before the "@@".
	got := collectedFrom(t, "?m@C@@QAEXXZ", "?m@C@v1@@QAEXXZ", "?m@C@v2@@QAEXXZ", "?other@C@v1@@QAEXXZ", "?xm@C@v2@@QAEXXZ")
	if len(got) != 2 || got[0].Index != 1 || got[1].Index != 2 {
		t.Fatalf("got %d variants, want the spellings 1 and 2: %+v", len(got), got)
	}
	for _, x := range got {
		if x.Function.Name != "?m@C@v1@@QAEXXZ" && x.Function.Name != "?m@C@v2@@QAEXXZ" {
			t.Errorf("picked %q", x.Function.Name)
		}
	}
}

func TestADecoratedSymbolOfAnotherClassIsNotPicked(t *testing.T) {
	if got := collectedFrom(t, "?m@C@@QAEXXZ", "?m@D@v1@@QAEXXZ", "?m@D@v2@@QAEXXZ"); len(got) != 0 {
		t.Fatalf("picked %+v", got)
	}
}

func TestASpellingWithTwoFunctionsOfTheNameIsLeftOut(t *testing.T) {
	// Two overloads in one namespace: which one is the target's cannot be told from the name, so the spelling is dropped.
	got := collectedFrom(t, "?f@@YAXXZ", "?f@v1@@YAXXZ", "?f@v1@@YAXH@Z", "?f@v2@@YAXXZ")
	if len(got) != 1 || got[0].Index != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestAPlainSymbolStillFindsItsSpellings(t *testing.T) {
	got := collectedFrom(t, "fn_00401000", "?fn_00401000@v1@@YAXXZ", "?fn_00401000@v2@@YAXXZ")
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}
