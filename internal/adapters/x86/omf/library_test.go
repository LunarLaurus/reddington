package omf

import (
	"bytes"
	"errors"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestALibraryGivesEachModuleWithItsName(t *testing.T) {
	first := x86fixture.OMF16(x86fixture.Module16{Name: "strlen", Code: []byte{0x55, 0x8b, 0xec, 0x5d, 0xcb}})
	second := x86fixture.OMF16(x86fixture.Module16{Name: "memcpy", Code: []byte{0x33, 0xc0, 0xcb},
		Refs: []x86fixture.Ref16{{Offset: 0, Loc: x86fixture.OMFOffset16, Symbol: "_x"}}})
	lib := library(32, first, importModule("_Beep", "SOUND", 3, ""), second)
	mods, err := Modules(lib)
	if err != nil {
		t.Fatal(err)
	}
	if len(mods) != 3 {
		t.Fatalf("%d modules, want 3", len(mods))
	}
	if !bytes.Equal(mods[0].Data, first) || !bytes.Equal(mods[2].Data, second) {
		t.Error("a module's bytes are not the object as written")
	}
	if mods[1].Name != "_Beep" || mods[0].Name == "" {
		t.Errorf("names %q, %q", mods[0].Name, mods[1].Name)
	}
	obj, err := Parse(mods[2].Data)
	if err != nil {
		t.Fatalf("a module does not parse as an object: %v", err)
	}
	if len(obj.Segments) == 0 || len(obj.Segments[0].Data) != 3 {
		t.Errorf("segments %+v", obj.Segments)
	}
}

func TestALibraryCutShortOrNotALibraryIsRefused(t *testing.T) {
	lib := library(32, x86fixture.OMF16(x86fixture.Module16{Name: "f", Code: []byte{0xcb}}))
	object := x86fixture.OMF16(x86fixture.Module16{Name: "f", Code: []byte{0xcb}})
	for _, bad := range [][]byte{nil, lib[:len(lib)-11], object} {
		if _, err := Modules(bad); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%d bytes: err = %v", len(bad), err)
		}
	}
}
