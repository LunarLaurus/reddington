package omf

import (
	"reflect"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

// Borland writes a LINNUM record for the code of a segment when it is asked for line numbers.
func TestLineNumbersOfASegmentAreRead(t *testing.T) {
	data := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: []byte{0x40, 0x40, 0xc3}}})
	// group 0, segment 1; line 4 at offset 0, line 6 at offset 1, and line 0, which names no line.
	record := x86fixture.OMFRecord(0x95, []byte{0, 1, 4, 0, 0, 0, 0, 0, 6, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0})
	end := 0
	for end < len(data) && data[end] != 0x8a {
		end += 3 + int(data[end+1]) + int(data[end+2])<<8
	}
	data = append(data[:end:end], append(record, data[end:]...)...)
	obj, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	fns, err := obj.Functions()
	if err != nil || len(fns) != 1 {
		t.Fatalf("functions: %v, %v", fns, err)
	}
	if want := []object.Line{{Offset: 0, Line: 4}, {Offset: 1, Line: 6}}; !reflect.DeepEqual(fns[0].Lines, want) {
		t.Errorf("lines = %v, want %v", fns[0].Lines, want)
	}
}
