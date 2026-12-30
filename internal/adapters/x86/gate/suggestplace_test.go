package gate

import (
	"maps"
	"testing"

	"reddington/internal/adapters/x86/object"
)

func TestSuggestPlaceNamesWhatAPointerStandsFor(t *testing.T) {
	obj := &object.Object{
		Segments: []*object.Segment{{Code: true}, {}},
		Publics: []object.Public{
			{Name: "@cThing@Draw$qv", Segment: 0, Offset: 0},
			{Name: "@fn_00401020$qv", Segment: 0, Offset: 0x20},
			{Name: "@cThing@sPoints", Segment: 1, Offset: 4},
			{Name: "_g_00403004", Segment: 1, Offset: 4},
		},
	}
	syms := func(derive bool) symbolResolver {
		return symbolResolver{fromNames: true, suggest: &Suggestions{Derive: derive}}
	}
	for _, test := range []struct {
		name   string
		derive bool
		seg    int
		off    uint32
		want   map[string]uint32
	}{
		{"inside a method: the public before it", false, 0, 0x08, map[string]uint32{"@cThing@Draw$qv": 0x401000}},
		{"a name that spells its address is not suggested", false, 0, 0x20, map[string]uint32{}},
		{"a symbol file holds it all the same", true, 0, 0x20, map[string]uint32{"@fn_00401020$qv": 0x401008}},
		{"data: the unknown publics at exactly that place", true, 1, 4, map[string]uint32{"@cThing@sPoints": 0x401008}},
		{"data: none between publics", true, 1, 6, map[string]uint32{}},
		{"no such segment", true, 5, 0, map[string]uint32{}},
	} {
		s := syms(test.derive)
		suggestPlace(obj, test.seg, test.off, 0x401008, s)
		if got, _ := s.suggest.Found(); !maps.Equal(got, test.want) {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
}

func TestOnlyASymbolRunTakesTheProgramsOwnNames(t *testing.T) {
	for _, derive := range []bool{false, true} {
		s := &Suggestions{Derive: derive}
		r := symbolResolver{imports: func(string) (uint32, bool) { return 0x402000, true }, suggest: s}
		if a, ok := r.resolve("LoadCursorA"); !ok || a != 0x402000 {
			t.Fatalf("resolve: %#x %v", a, ok)
		}
		if got, _ := s.Found(); (len(got) == 1) != derive {
			t.Errorf("derive %v: %v", derive, got)
		}
	}
}
