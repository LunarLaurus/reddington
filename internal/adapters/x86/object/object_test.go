package object

import (
	"errors"
	"testing"
)

// startupObject is what Borland C++ writes for a file that defines one static object: a code segment with no public
// symbol that holds the start-up function (46 bytes) and the exit function (20 bytes), and the _INIT_ and _EXIT_ records
// that point at them. A public function before them shows that their extents end at each other and at the segment's end.
func startupObject() *Object {
	code := make([]byte, 0x10+0x2e+0x14)
	text := &Segment{Name: "_TEXT", Class: "CODE", Code: true, Length: uint32(len(code)), Data: code,
		Mask: make([]bool, len(code))}
	record := func(name string, at uint32) *Segment {
		data := []byte{0x00, 0x20, byte(at), 0, 0, 0}
		return &Segment{Name: name, Class: "INITDATA", Length: 6, Data: data, Mask: make([]bool, 6),
			Fixups: []Fixup{{Offset: 2, Width: 4, TargetSegment: 1}}}
	}
	return &Object{Format: "omf", Segments: []*Segment{text, record("_INIT_", 0x10), record("_EXIT_", 0x3e)},
		Publics: []Public{{Name: "@f$qv", Segment: 0, Offset: 0}}}
}

func TestTheStartupAndExitFunctionsAreFoundByTheirRecords(t *testing.T) {
	obj := startupObject()
	for name, want := range map[string][2]uint32{"_INIT_": {0x10, 0x2e}, "_EXIT_": {0x3e, 0x14}} {
		f, err := obj.Find(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if f.Offset != want[0] || len(f.Bytes) != int(want[1]) || f.Name != name {
			t.Errorf("%s: %q at %#x, %d bytes; want %#x, %d bytes", name, f.Name, f.Offset, len(f.Bytes), want[0], want[1])
		}
	}
	funcs, err := obj.Functions()
	if err != nil || len(funcs) != 1 || funcs[0].Name != "@f$qv" {
		t.Errorf("Functions() = %d functions, %v; the start-up functions must not be listed there", len(funcs), err)
	}
}

func TestOnlyTheExactNameFindsAStartupFunction(t *testing.T) {
	obj := startupObject()
	if _, err := obj.Find("_INIT"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a part of the name found the start-up function: %v", err)
	}
	obj.Segments[1].Fixups[0].TargetSegment = 2 // a record that points at data is not a function
	if _, err := obj.Find("_INIT_"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a record into data gave a function: %v", err)
	}
}
