package coff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

var funcs = []x86fixture.Func{
	{Name: "?a@@YAHXZ", Code: []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}, Fixups: []int{4}},
	{Name: "_b", Code: []byte{0x33, 0xc0, 0xc3}},
}

func TestParseFunctionsAndRelocationMask(t *testing.T) {
	obj, err := Parse(x86fixture.COFF(funcs))
	if err != nil {
		t.Fatal(err)
	}
	if obj.Format != "coff" || len(obj.Segments) != 1 || obj.Segments[0].Name != ".text" || !obj.Segments[0].Code {
		t.Fatalf("segments = %+v", obj.Segments)
	}
	if len(obj.Externs) != 1 || obj.Externs[0] != "_ext" {
		t.Fatalf("externs = %v", obj.Externs)
	}
	a, err := obj.Find("?a@@YAHXZ") // a name longer than 8 bytes lives in the string table
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes, funcs[0].Code) {
		t.Fatalf("a = %x", a.Bytes)
	}
	for i, m := range a.Mask {
		if want := i >= 4 && i < 8; m != want {
			t.Fatalf("mask[%d] = %v", i, m)
		}
	}
	b, err := obj.Find("_b")
	if err != nil || !bytes.Equal(b.Bytes, funcs[1].Code) {
		t.Fatalf("b = %+v, %v", b, err)
	}
	_, err = obj.Find("missing")
	if !errors.Is(err, object.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	// The message names what the object does define, so the author sees which function to keep or which symbol to list.
	if want := `(object defines 2 code functions: "?a@@YAHXZ", "_b")`; !strings.Contains(err.Error(), want) {
		t.Fatalf("message %q does not name the functions", err)
	}
}

// A reference to a static label of the object's own sections, as Visual C++ writes for its exception handler stub ($L211)
// or a section symbol (.rdata), is a reference into that section at the label's offset, as OMF writes it: the gate can then
// check it by content. The label itself is no public.
func TestAReferenceToAStaticLabelIsAReferenceIntoItsSection(t *testing.T) {
	fs := []x86fixture.Func{
		{Name: "_f", Code: []byte{0xb8, 0, 0, 0, 0, 0xc3}, Refs: []x86fixture.Ref{{Offset: 1, Symbol: "$L211"}}},
		{Name: "$L211", Code: []byte{0x90, 0xc3}, Static: true},
	}
	obj, err := Parse(x86fixture.COFF(fs))
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("_f")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Fixups) != 1 {
		t.Fatalf("fixups = %+v", f.Fixups)
	}
	if fx := f.Fixups[0]; fx.Symbol != "" || fx.TargetSegment != 1 || fx.Displacement != 6 || fx.Relative || fx.Width != 4 {
		t.Errorf("fixup = %+v, want one into segment 1 at offset 6", fx)
	}
	if _, err := obj.Find("$L211"); !errors.Is(err, object.ErrNotFound) {
		t.Errorf("the static label is a function: %v", err)
	}
	for _, e := range obj.Externs {
		if e == "$L211" {
			t.Errorf("the static label is an external: %v", obj.Externs)
		}
	}
}

func TestTheCompIDStampIsRead(t *testing.T) {
	obj, err := Parse(x86fixture.COFFStamped(funcs, 0x00600c05))
	if err != nil {
		t.Fatal(err)
	}
	if obj.CompID != 0x00600c05 {
		t.Fatalf("CompID = %#x", obj.CompID)
	}
	if len(obj.Publics) != len(funcs) || len(obj.Externs) != 1 {
		t.Fatalf("the stamp became a symbol: publics %v externs %v", obj.Publics, obj.Externs)
	}
	plain, err := Parse(x86fixture.COFF(funcs))
	if err != nil || plain.CompID != 0 {
		t.Fatalf("an object without a stamp: %#x, %v", plain.CompID, err)
	}
}

func TestEveryTruncationIsAnError(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	for n := 0; n < len(raw); n++ {
		if _, err := Parse(raw[:n]); err == nil {
			t.Fatalf("a %d-byte prefix of a %d-byte object parsed without error", n, len(raw))
		}
	}
}

func TestEveryByteFlipIsSafe(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	for i := range raw {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			bad := append([]byte(nil), raw...)
			bad[i] ^= x
			_, _ = Parse(bad)
		}
	}
}

func TestRefusals(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	arm := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(arm, 0x1c0)
	if _, err := Parse(arm); !errors.Is(err, ErrUnsupported) {
		t.Errorf("non-i386 machine: got %v", err)
	}
	big := make([]byte, 64)
	big[2], big[3] = 0xff, 0xff
	if _, err := Parse(big); !errors.Is(err, ErrUnsupported) {
		t.Errorf("bigobj: got %v", err)
	}
	if _, err := Parse([]byte("MZ" + string(make([]byte, 40)))); !errors.Is(err, ErrCorrupt) {
		t.Errorf("exe: got %v", err)
	}
	// Both an import record and a big-object file start with the words 0 and 0xffff; the version tells them apart.
	record := make([]byte, 64)
	record[2], record[3] = 0xff, 0xff
	_, err := Parse(record)
	if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "import record") ||
		strings.Contains(err.Error(), "bigobj") {
		t.Errorf("import record (version 0): got %v", err)
	}
	bigObj := bytes.Clone(record)
	bigObj[4] = 2
	_, err = Parse(bigObj)
	if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "bigobj") {
		t.Errorf("bigobj (version 2): got %v", err)
	}
	if _, err := Parse(nil); !errors.Is(err, ErrCorrupt) {
		t.Errorf("empty: got %v", err)
	}
}

func TestRelocationOutsideDataIsAnError(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	// The relocation table follows the 20-byte header, 40-byte section header and 13 bytes of code.
	rel := 20 + 40 + 13
	binary.LittleEndian.PutUint32(raw[rel:], 0x1000)
	if _, err := Parse(raw); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(x86fixture.COFF(funcs))
	f.Add([]byte{})
	f.Add(make([]byte, 20))
	f.Fuzz(func(t *testing.T, data []byte) {
		obj, err := Parse(data)
		if err != nil {
			return
		}
		for _, s := range obj.Segments {
			if len(s.Mask) != len(s.Data) {
				t.Fatalf("segment %q: mask %d, data %d", s.Name, len(s.Mask), len(s.Data))
			}
		}
		for _, p := range obj.Publics {
			if p.Segment < 0 || p.Segment >= len(obj.Segments) {
				t.Fatalf("public %q points at segment %d", p.Name, p.Segment)
			}
		}
		_, _ = obj.Functions()
	})
}

// TestLineNumbersAreRead lays out one section with three line records of a function that begins on line 7.
func TestLineNumbersAreRead(t *testing.T) {
	const sym = 200
	data := make([]byte, 400)
	put := func(at int, v uint32, line uint16) {
		binary.LittleEndian.PutUint32(data[at:], v)
		binary.LittleEndian.PutUint16(data[at+4:], line)
	}
	put(100, 0, 0) // the function is symbol 0
	put(106, 3, 1)
	put(112, 9, 4)
	binary.LittleEndian.PutUint32(data[sym+symbolSize:], 2)     // its auxiliary record: .bf is symbol 2
	binary.LittleEndian.PutUint16(data[sym+3*symbolSize+4:], 7) // the one of .bf: line 7
	got := sectionLines(data, 100, 3, sym, 4)
	if len(got) != 2 || got[0] != (object.Line{Offset: 3, Line: 7}) || got[1] != (object.Line{Offset: 9, Line: 10}) {
		t.Errorf("lines %v", got)
	}
	put(100, 99, 0) // a function that does not exist
	if got = sectionLines(data, 100, 3, sym, 4); got != nil {
		t.Errorf("lines of no function: %v", got)
	}
	if got = sectionLines(data, 390, 3, sym, 4); got != nil {
		t.Errorf("lines behind the file: %v", got)
	}
}
