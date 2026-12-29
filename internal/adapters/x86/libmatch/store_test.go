package libmatch

import (
	"bytes"
	"reflect"
	"testing"
)

// The store must give the matchers the same answer as the library, and hold none of the library's bytes.
func TestAStoreMatchesLikeItsLibraryAndKeepsNoBytes(t *testing.T) {
	callee := Candidate{Name: "_callee", Member: "a.obj", Whole: true,
		Code: []byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3}, Mask: make([]bool, 7)}
	caller := Candidate{Name: "_caller", Member: "b.obj",
		Code: []byte{0xe8, 0, 0, 0, 0, 0x83, 0xc0, 0x07, 0xc3}, Mask: []bool{false, true, true, true, true, false, false, false, false},
		Calls: []Call{{Offset: 1, Callee: "_callee"}}}
	lib := Library{Name: "X.LIB", SHA256: "00", Functions: []Candidate{callee, caller},
		Skipped: map[string]int{"not i386": 2}}

	data, err := EncodeStore(lib)
	if err != nil {
		t.Fatal(err)
	}
	again, err := EncodeStore(lib)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatalf("the same library gave different stores: %v", err)
	}
	got, err := DecodeStore(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Functions {
		if c.Code != nil {
			t.Fatalf("%s: the store gave bytes back", c.Name)
		}
	}
	if !reflect.DeepEqual(got.Skipped, lib.Skipped) || got.Name != lib.Name {
		t.Errorf("name or skipped members were lost: %+v", got)
	}
	// _caller at 0x1000 calls 0x1009, where _callee lies.
	program := []byte{0xe8, 0x04, 0, 0, 0, 0x83, 0xc0, 0x07, 0xc3, 0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3}
	starts := []uint32{0x1000, 0x1009}
	window := func(start uint32) []byte { return program[start-0x1000:] }
	want := Match(starts, window, lib.Functions)
	if have := Match(starts, window, got.Functions); !reflect.DeepEqual(have, want) || len(want.Rows) != 2 {
		t.Errorf("the store matched %+v, the library %+v", have, want)
	}
}

func TestAStoreOfSegmentsPlacesLikeItsLibrary(t *testing.T) {
	// A far call the linker made near (nop for the 0x9a), then a masked word, then plain bytes.
	shape := Shape{Module: "m", Name: "_TEXT", Code: []byte{0x9a, 0, 0, 0, 0, 0x8b, 0xc3, 0x5d, 0xcb},
		Mask: []bool{false, true, true, true, true, false, false, false, false}, NearCalls: []int{0}}
	lib := Library{Modules: 2, Segments: []Shape{shape, {Module: "bad", Unreadable: "why"}}}
	data, err := EncodeStore(lib)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeStore(data)
	if err != nil {
		t.Fatal(err)
	}
	target := []byte{0xcc, 0x90, 1, 2, 3, 4, 0x8b, 0xc3, 0x5d, 0xcb, 0xcc}
	want := PlaceShapes(lib.Segments, target)
	if have := PlaceShapes(got.Segments, target); !reflect.DeepEqual(have, want) || want[0].Verdict != Placed {
		t.Errorf("the store placed %+v, the library %+v", have, want)
	}
	if got.Modules != 2 {
		t.Errorf("modules = %d", got.Modules)
	}
}

func TestADamagedStoreIsRefused(t *testing.T) {
	data, err := EncodeStore(Library{Functions: []Candidate{{Name: "f", Code: []byte{0xc3}, Mask: []bool{false}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStore(data[:len(data)/2]); err == nil {
		t.Error("a truncated store was read")
	}
	if _, err := maskOf([]int{3, 4}, 5); err == nil {
		t.Error("a relocation past the end was accepted")
	}
}
