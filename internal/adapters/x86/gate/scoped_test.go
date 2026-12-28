package gate

import "testing"

func TestScopedSymbols(t *testing.T) {
	syms := map[string]uint32{"_$E1": 1, "src/a.cpp|_$E1": 2, "src/b.cpp|_$E1": 3}
	for source, want := range map[string]uint32{"src/a.cpp": 2, "src/b.cpp": 3, "src/c.cpp": 1, "": 1} {
		if got := scopedSymbols(syms, source)["_$E1"]; got != want {
			t.Errorf("source %q: got %d, want %d", source, got, want)
		}
	}
	if syms["_$E1"] != 1 {
		t.Error("the caller's map was changed")
	}
}

func TestScopedSymbolsIgnoreEntriesWithNoSymbolOrNoSource(t *testing.T) {
	syms := map[string]uint32{"_x": 1, "src/a.cpp|": 2, "|_x": 3}
	if got := scopedSymbols(syms, "src/a.cpp"); got["_x"] != 1 || len(got) != len(syms) {
		t.Errorf("an entry with no symbol changed the map: %v", got)
	}
	if got := scopedSymbols(syms, ""); got["_x"] != 1 {
		t.Errorf("an entry with no source applied to a function with no source: %v", got)
	}
}

func TestACheckUsesTheEntryOfTheFunctionsOwnSourceOnly(t *testing.T) {
	cases := map[string]struct {
		scope string
		same  bool
	}{
		"the function's own source":   {"f.c|_near", true},
		"a different source":          {"g.c|_near", false},
		"the source as a bare prefix": {"f|_near", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := workspace16(t, program16(true))
			cfg.Symbols["_near"] = 2<<16 | 0x136 // the plain entry is wrong
			cfg.Symbols[c.scope] = 2<<16 | 0x134 // the scoped one is right
			v, _ := check16Verdict(t, cfg, module16())
			if v.Same != c.same {
				t.Errorf("Same %v, want %v: %s", v.Same, c.same, v.Reason)
			}
		})
	}
}
