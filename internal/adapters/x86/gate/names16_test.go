package gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// constRefs is added to an index into ConstRefs to tell it from one into Refs.
const constRefs = 100

// namesRun gates module16 with the names of its references replaced (by index into Refs) and with the symbol file
// emptied of the publics those names stand for, so only the names say where they are. Index 1 is _near (2:0134),
// 3 is _far (3:0010) and 4 is _callee (1:0040); constRefs+0 is the selector of _far in CONST.
func namesRun(t *testing.T, fromNames bool, names map[int]string, keep map[string]uint32) Verdict {
	t.Helper()
	cfg := workspace16(t, program16(true))
	cfg.SymbolsFromNames = fromNames
	for _, sym := range []string{"_near", "_far", "_callee"} {
		delete(cfg.Symbols, sym)
	}
	for sym, at := range keep {
		cfg.Symbols[sym] = at
	}
	m := module16()
	for i, name := range names {
		if i >= constRefs {
			m.ConstRefs[i-constRefs].Symbol = name
		} else {
			m.Refs[i].Symbol = name
		}
	}
	v, _ := check16Verdict(t, cfg, m)
	return v
}

// A 16-bit source names what SIMANTW.SYM does not after its address, segment and offset in eight hex digits, as a 32-bit
// source names it after the address: fn_00010040 is 1:0040.
func TestSixteenBitAnAddressInTheNameIsResolved(t *testing.T) {
	good := map[int]string{1: "_g_00020134", 3: "_g_00030010", constRefs: "_g_00030010", 4: "_fn_00010040"}
	if v := namesRun(t, true, good, nil); !v.Same || v.Resolved != 4 || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	for name, v := range map[string]Verdict{
		"another offset":                   namesRun(t, true, map[int]string{1: "_g_00020136", 4: "_fn_00010040"}, nil),
		"another function":                 namesRun(t, true, map[int]string{1: "_g_00020134", 4: "_fn_00010042"}, nil),
		"a segment the program lacks":      namesRun(t, true, map[int]string{1: "_g_00090134", 4: "_fn_00090040"}, nil),
		"the segment after the last one":   namesRun(t, true, map[int]string{1: "_g_00040134", 4: "_fn_00010040"}, nil),
		"segment zero":                     namesRun(t, true, map[int]string{1: "_g_00000134", 4: "_fn_00000040"}, nil),
		"names not read":                   namesRun(t, false, good, nil),
		"a name that spells two addresses": namesRun(t, true, map[int]string{1: "_g_00020134_g_00020136", 4: "_fn_00010040"}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			if v.Same {
				t.Errorf("SAME: %s", v.Reason)
			}
		})
	}
}

func TestSixteenBitANameSpellsASegmentOfTheProgramOrNothing(t *testing.T) {
	c := distanceCompare(t, []byte{0xcb}, nil, nil) // the program has segments 1 to 3
	c.names = nameRule16(Config{Compiler: "msc-7.0", SymbolsFromNames: true})
	for name, want := range map[string]bool{"_g_00000134": false, "_g_00010134": true, "_g_00030134": true,
		"_g_00040134": false, "_g_00020134x": false, "_other": false} {
		if _, ok := c.lookup(name); ok != want {
			t.Errorf("%s: resolved %v", name, ok)
		}
	}
}

// A far call to a function of the same segment that the linker made near (nop; push cs; call near), the callee named by
// its address.
func TestSixteenBitAFarCallMadeNearIsResolvedThroughAName(t *testing.T) {
	at := 0x10
	rel := 0x40 - (at + 7)
	code := []byte{0x6a, 0x00, 0x90, 0x0e, 0xe8, byte(rel), byte(rel >> 8), 0x83, 0xc4, 0x02, 0xcb}
	seg1 := make([]byte, 0x80)
	copy(seg1[at:], code)
	prog := fx.NE([]fx.NESegment{{Code: true, Data: seg1}, {Data: make([]byte, 0x10)}, {Code: true, Data: make([]byte, 0x80)}},
		nil, nil, nil)
	run := func(callee string, fromNames bool) Verdict {
		cfg := workspace16(t, prog)
		cfg.Function.Size = len(code)
		cfg.SymbolsFromNames = fromNames
		cfg.Symbols = map[string]uint32{"_F": 1<<16 | uint32(at)}
		v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F",
			Code: []byte{0x6a, 0x00, 0x9a, 0, 0, 0, 0, 0x83, 0xc4, 0x02, 0xcb},
			Refs: []fx.Ref16{{Offset: 3, Loc: fx.OMFPointer16, Symbol: callee}}})
		return v
	}
	if v := run("_fn_00010040", true); !v.Same || v.Resolved != 1 || v.Masked != 0 {
		t.Errorf("verdict %+v", v)
	}
	if v := run("_fn_00010042", true); v.Same {
		t.Errorf("SAME with another function: %s", v.Reason)
	}
	if v := run("_fn_00010040", false); v.Same {
		t.Errorf("SAME with names not read")
	}
}

func TestSixteenBitAnEntryInTheSymbolFileWinsOverTheName(t *testing.T) {
	// The name says 2:0134, which is where the program has the word; the symbol file says 2:0136.
	names := map[int]string{1: "_g_00020134", 3: "_g_00030010", 4: "_fn_00010040"}
	v := namesRun(t, true, names, map[string]uint32{"_g_00020134": 2<<16 | 0x136})
	if v.Same {
		t.Errorf("SAME: the name was read before the symbol file")
	}
}

func TestSixteenBitTheNameRuleIsTheFamilysWhenNamesAreRead(t *testing.T) {
	if nameRule16(Config{Compiler: "msc-7.0"}) != nil {
		t.Error("a rule without --symbols-from-names")
	}
	rule := nameRule16(Config{Compiler: "msc-7.0", SymbolsFromNames: true})
	if a, ok := rule("_fn_00010040"); !ok || a != 1<<16|0x40 {
		t.Errorf("_fn_00010040: %#x %v", a, ok)
	}
	if rule := nameRule16(Config{Compiler: "no-such-profile", SymbolsFromNames: true}); rule == nil {
		t.Error("no rule for a profile the gate does not know")
	}
}

func TestSixteenBitDistanceReadsTheNameOfAFarCallTheLinkerMadeNear(t *testing.T) {
	target := []byte{0x90, 0x0e, 0xe8, 0x2b, 0x00, 0xcb}
	f := object.Function{Bytes: []byte{0x9a, 0, 0, 0, 0, 0xcb}, Mask: make([]bool, 6),
		Fixups: []object.Fixup{{Offset: 1, Width: 4, Kind: object.FixupPointer, Symbol: "_fn_00010040"}}}
	if d := distanceOf(t, target, nil, f, nil, len(target)); d == (Distance{}) {
		t.Error("a name was read although names are not")
	}
	c := distanceCompare(t, target, nil, nil)
	c.names = nameRule16(Config{Compiler: "msc-7.0", SymbolsFromNames: true})
	if d := c.distance(f, target, len(target)); d != (Distance{}) {
		t.Errorf("distance %v", d)
	}
}
