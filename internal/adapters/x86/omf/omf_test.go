package omf

import (
	"bytes"
	"errors"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

var twoFuncs = []x86fixture.Func{
	{Name: "@a$qv", Code: []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}, Fixups: []int{4}},
	{Name: "@b$qv", Code: []byte{0x33, 0xc0, 0xc3}},
}

func TestParseFindsFunctionsAndMask(t *testing.T) {
	obj, err := Parse(x86fixture.OMF(twoFuncs))
	if err != nil {
		t.Fatal(err)
	}
	if obj.Format != "omf" || len(obj.Segments) != 1 || obj.Segments[0].Name != "_TEXT" || !obj.Segments[0].Code {
		t.Fatalf("unexpected segments: %+v", obj.Segments)
	}
	if len(obj.Externs) != 1 || obj.Externs[0] != "_ext" {
		t.Fatalf("externs = %v", obj.Externs)
	}
	a, err := obj.Find("@a$qv")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes, twoFuncs[0].Code) {
		t.Fatalf("a bytes = %x", a.Bytes)
	}
	for i, m := range a.Mask {
		if want := i >= 4 && i < 8; m != want {
			t.Fatalf("mask[%d] = %v, want %v", i, m, want)
		}
	}
	b, err := obj.Find("b$q") // a substring of the mangled name
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.Bytes, twoFuncs[1].Code) || b.Offset != 10 {
		t.Fatalf("b = %+v", b)
	}
}

func TestFindNotFoundAndAmbiguous(t *testing.T) {
	obj, err := Parse(x86fixture.OMF(twoFuncs))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.Find("nothing"); !errors.Is(err, object.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if _, err := obj.Find("$qv"); !errors.Is(err, object.ErrAmbiguous) {
		t.Fatalf("want ErrAmbiguous, got %v", err)
	}
}

func TestChecksumIsEnforced(t *testing.T) {
	raw := x86fixture.OMF(twoFuncs)
	// The THEADR record is 3 header bytes, 6 body bytes, 1 checksum; change a body byte.
	bad := append([]byte(nil), raw...)
	bad[4] ^= 0x01
	if _, err := Parse(bad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for a bad checksum, got %v", err)
	}
}

func TestEveryTruncationIsAnError(t *testing.T) {
	raw := x86fixture.OMF(twoFuncs)
	for n := 0; n < len(raw); n++ {
		if _, err := Parse(raw[:n]); err == nil {
			t.Fatalf("a %d-byte prefix of a %d-byte object parsed without error", n, len(raw))
		}
	}
}

func TestEveryByteFlipIsSafe(t *testing.T) {
	raw := x86fixture.OMF(twoFuncs)
	for i := range raw {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			bad := append([]byte(nil), raw...)
			bad[i] ^= x
			_, _ = Parse(bad) // must not panic
		}
	}
}

func TestRefusesOtherFormats(t *testing.T) {
	cases := map[string][]byte{
		"empty":   nil,
		"library": {0xF0, 0x03, 0x00, 0x00, 0x00, 0x00},
		"exe":     []byte("MZ\x90\x00"),
		"coff":    {0x4c, 0x01, 0x00, 0x00},
		"junk":    {0x01, 0x02, 0x03},
	}
	for name, raw := range cases {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Parse(cases["library"]); !errors.Is(err, ErrUnsupported) {
		t.Errorf("library: want ErrUnsupported, got %v", err)
	}
}

func TestComdatIsUnsupported(t *testing.T) {
	raw := x86fixture.OMFRecord(0x80, x86fixture.OMFName("t"))
	raw = append(raw, x86fixture.OMFRecord(0xC2, []byte{0, 0, 0, 0, 0, 0})...)
	raw = append(raw, x86fixture.OMFRecord(0x8A, []byte{0})...)
	if _, err := Parse(raw); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("want ErrUnsupported, got %v", err)
	}
}

func TestMissingModendIsAnError(t *testing.T) {
	raw := x86fixture.OMFRecord(0x80, x86fixture.OMFName("t"))
	if _, err := Parse(raw); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

// build32 assembles a module that uses only the 32-bit record forms.
func build32() []byte {
	rec := x86fixture.OMFRecord
	var ln []byte
	for _, s := range []string{"", "_TEXT", "CODE"} {
		ln = append(ln, x86fixture.OMFName(s)...)
	}
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0x96, ln)...)
	out = append(out, rec(0x99, []byte{0x28, 8, 0, 0, 0, 2, 3, 1})...)             // SEGDEF32, length 8
	out = append(out, rec(0x91, []byte{0, 1, 3, 'f', 'o', 'o', 0, 0, 0, 0, 0})...) // PUBDEF32 at 0
	out = append(out, rec(0xA1, []byte{1, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})...) // LEDATA32
	// FIXUPP32: fixup at data offset 2, location type 9, frame method 5, target method 2 with a 4-byte displacement.
	loc := 0xC000 | 9<<10 | 2
	out = append(out, rec(0x9D, []byte{byte(loc >> 8), byte(loc), 0x50 | 0x02, 1, 0, 0, 0, 0})...)
	return append(out, rec(0x8B, []byte{0})...)
}

func TestThirtyTwoBitForms(t *testing.T) {
	obj, err := Parse(build32())
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("foo")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.Bytes, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("bytes = %v", f.Bytes)
	}
	want := []bool{false, false, true, true, true, true, false, false}
	for i := range want {
		if f.Mask[i] != want[i] {
			t.Fatalf("mask = %v, want %v", f.Mask, want)
		}
	}
}

func TestLidataExpandsAndFixupRepeats(t *testing.T) {
	rec := x86fixture.OMFRecord
	var ln []byte
	for _, s := range []string{"", "_DATA", "DATA"} {
		ln = append(ln, x86fixture.OMFName(s)...)
	}
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0x96, ln)...)
	out = append(out, rec(0x98, []byte{0x28, 12, 0, 2, 3, 1})...)
	// LIDATA: repeat 3 times a block holding the 4 content bytes 1,2,3,4.
	out = append(out, rec(0xA2, []byte{1, 0, 0, 3, 0, 0, 0, 4, 1, 2, 3, 4})...)
	// The content starts at record data offset 5 (rep 2, count 2, length 1); fixup its first byte, width 4.
	loc := 0xC000 | 9<<10 | 5
	out = append(out, rec(0x9C, []byte{byte(loc >> 8), byte(loc), 0x50 | 0x04 | 0x02, 1})...)
	out = append(out, rec(0x8A, []byte{0})...)
	obj, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	seg := obj.Segments[0]
	if !bytes.Equal(seg.Data, []byte{1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4}) {
		t.Fatalf("data = %v", seg.Data)
	}
	for i, m := range seg.Mask { // every copy's first four bytes: the whole segment
		if !m {
			t.Fatalf("mask[%d] not set: %v", i, seg.Mask)
		}
	}
}

func TestLidataBombIsRefused(t *testing.T) {
	rec := x86fixture.OMFRecord
	var ln []byte
	for _, s := range []string{"", "_DATA", "DATA"} {
		ln = append(ln, x86fixture.OMFName(s)...)
	}
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0x96, ln)...)
	out = append(out, rec(0x98, []byte{0x28, 0, 0, 2, 3, 1})...)
	out = append(out, rec(0xA3, []byte{1, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 1, 7})...)
	out = append(out, rec(0x8A, []byte{0})...)
	if _, err := Parse(out); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("want ErrUnsupported for a huge iteration, got %v", err)
	}
}

func TestBorlandComdefVirtualSegment(t *testing.T) {
	rec := x86fixture.OMFRecord
	var ln []byte
	for _, s := range []string{"", "_TEXT", "CODE"} {
		ln = append(ln, x86fixture.OMFName(s)...)
	}
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0x96, ln)...)
	out = append(out, rec(0x98, []byte{0x28, 0, 0, 2, 3, 1})...)
	// COMDEF: name, type index 0, data type 1 (the SEGDEF it lives in), length 3.
	out = append(out, rec(0xB0, append(x86fixture.OMFName("@T@get$qv"), 0, 1, 3))...)
	// LEDATA into virtual segment 0x4000+1, offset 0.
	out = append(out, rec(0xA0, []byte{0xC0, 0x01, 0, 0, 0x33, 0xc0, 0xc3})...)
	out = append(out, rec(0x8A, []byte{0})...)
	obj, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("get")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.Bytes, []byte{0x33, 0xc0, 0xc3}) {
		t.Fatalf("bytes = %x", f.Bytes)
	}
	if !obj.Segments[1].Communal {
		t.Fatal("virtual segment is not marked communal")
	}
}

func TestDataCommunalIsNotAFunction(t *testing.T) {
	rec := x86fixture.OMFRecord
	var ln []byte
	for _, s := range []string{"", "_TEXT", "CODE", "_DATA", "DATA"} {
		ln = append(ln, x86fixture.OMFName(s)...)
	}
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0x96, ln)...)
	out = append(out, rec(0x98, []byte{0x28, 0, 0, 2, 3, 1})...) // SEGDEF 1: _TEXT
	out = append(out, rec(0x98, []byte{0x28, 0, 0, 4, 5, 1})...) // SEGDEF 2: _DATA
	// A communal placed in SEGDEF 2 (data), such as a vtable.
	out = append(out, rec(0xB0, append(x86fixture.OMFName("@T@"), 0, 2, 4))...)
	out = append(out, rec(0xA0, []byte{0xC0, 0x01, 0, 0, 1, 2, 3, 4})...)
	out = append(out, rec(0x8A, []byte{0})...)
	obj, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.Find("@T@"); !errors.Is(err, object.ErrNotFound) {
		t.Fatalf("a data communal was found as a function: %v", err)
	}
}

func TestRecordsThatChangeNumberingOrDataAreUnsupported(t *testing.T) {
	for _, typ := range []byte{0xB8, 0xBC, 0xB2, 0xB3, 0xC8, 0xC9} {
		raw := x86fixture.OMFRecord(0x80, x86fixture.OMFName("t"))
		raw = append(raw, x86fixture.OMFRecord(typ, []byte{0, 0, 0})...)
		raw = append(raw, x86fixture.OMFRecord(0x8A, []byte{0})...)
		if _, err := Parse(raw); !errors.Is(err, ErrUnsupported) {
			t.Errorf("record %#x: want ErrUnsupported, got %v", typ, err)
		}
	}
}

func TestUnknownVirtualSegmentIsAnError(t *testing.T) {
	rec := x86fixture.OMFRecord
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0xA0, []byte{0xC0, 0x05, 0, 0, 1})...)
	out = append(out, rec(0x8A, []byte{0})...)
	if _, err := Parse(out); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(x86fixture.OMF(twoFuncs))
	f.Add(build32())
	f.Add([]byte{})
	f.Add([]byte{0x80, 0x01, 0x00, 0x7f})
	f.Fuzz(func(t *testing.T, data []byte) {
		obj, err := Parse(data)
		if err != nil {
			return
		}
		// A parsed object must be internally consistent: masks match data, publics point at segments.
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

func TestAFixupToTheModulesOwnSegmentRecordsWhichSegment(t *testing.T) {
	code := []byte{0x68, 2, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3, 0xa1, 8, 0, 0, 0, 0xc3}
	raw := x86fixture.OMFModule([]x86fixture.Func{{
		Name: "@f$qv", Code: code,
		SelfRefs: []x86fixture.SelfRef{{Offset: 1, Segment: "_DATA"}, {Offset: 12, Segment: "_TEXT"}},
		Refs:     []x86fixture.Ref{{Offset: 6, Symbol: "@g$qv", Rel: true}},
	}}, &x86fixture.Module{Data: []byte("ab\x00cd\x00"), BSS: 8})
	obj, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(obj.Segments) != 3 || obj.Segments[1].Name != "_DATA" || !bytes.Equal(obj.Segments[1].Data, []byte("ab\x00cd\x00")) ||
		obj.Segments[2].Name != "_BSS" || obj.Segments[2].Length != 8 {
		t.Fatalf("segments = %+v", obj.Segments)
	}
	f, err := obj.Find("@f$qv")
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint32]object.Fixup{}
	for _, fx := range f.Fixups {
		got[fx.Offset] = fx
	}
	if fx := got[1]; fx.Symbol != "" || fx.TargetSegment != 2 || fx.Relative {
		t.Errorf("fixup to _DATA = %+v, want TargetSegment 2", fx)
	}
	if fx := got[12]; fx.Symbol != "" || fx.TargetSegment != 1 {
		t.Errorf("fixup to _TEXT = %+v, want TargetSegment 1", fx)
	}
	if fx := got[6]; fx.Symbol != "@g$qv" || fx.TargetSegment != 0 || !fx.Relative {
		t.Errorf("fixup to an extern = %+v, want TargetSegment 0", fx)
	}
}

// build16 is a 16-bit module as Microsoft C 7.0 writes one: call far _g; mov ax, [_v]; mov ax, seg _v; retf.
func build16() []byte {
	rec := x86fixture.OMFRecord
	var ln []byte
	for _, s := range []string{"", "F_TEXT", "CODE"} {
		ln = append(ln, x86fixture.OMFName(s)...)
	}
	code := []byte{0x9a, 0, 0, 0, 0, 0xa1, 0, 0, 0xb8, 0, 0, 0xcb}
	out := rec(0x80, x86fixture.OMFName("t"))
	out = append(out, rec(0x96, ln)...)
	out = append(out, rec(0x98, []byte{0x28, byte(len(code)), 0, 2, 3, 1})...) // SEGDEF
	out = append(out, rec(0x8C, append(append(x86fixture.OMFName("_g"), 0), append(x86fixture.OMFName("_v"), 0)...))...)
	out = append(out, rec(0x90, []byte{0, 1, 2, '_', 'f', 0, 0, 0})...) // PUBDEF _f at 0
	out = append(out, rec(0xA0, append([]byte{1, 0, 0}, code...))...)   // LEDATA
	fix := func(locType, off, ext int) []byte {
		loc := 0xC000 | locType<<10 | off
		return []byte{byte(loc >> 8), byte(loc), 0x50 | 0x04 | 0x02, byte(ext)} // frame: the target; no displacement
	}
	var fx []byte
	fx = append(fx, fix(3, 1, 1)...) // a 16:16 pointer to _g
	fx = append(fx, fix(1, 6, 2)...) // the offset of _v
	fx = append(fx, fix(2, 9, 2)...) // the segment of _v
	out = append(out, rec(0x9C, fx)...)
	return append(out, rec(0x8A, []byte{0})...)
}

func TestSixteenBitFixupsKeepTheirKind(t *testing.T) {
	obj, err := Parse(build16())
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("_f")
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint32]object.Fixup{
		1: {Offset: 1, Width: 4, Symbol: "_g", Kind: object.FixupPointer},
		6: {Offset: 6, Width: 2, Symbol: "_v", Kind: object.FixupOffset},
		9: {Offset: 9, Width: 2, Symbol: "_v", Kind: object.FixupSegment},
	}
	if len(f.Fixups) != len(want) {
		t.Fatalf("fixups %+v", f.Fixups)
	}
	for _, fx := range f.Fixups {
		if fx != want[fx.Offset] {
			t.Errorf("fixup at %d = %+v, want %+v", fx.Offset, fx, want[fx.Offset])
		}
	}
}

func TestAComentRecordWithAWrongChecksumIsAccepted(t *testing.T) {
	raw := x86fixture.OMF(twoFuncs)
	const theadr = 10 // 3 header bytes, 6 body bytes, 1 checksum
	// A library-module comment as Borland's librarian writes it: class 0xa3, a name, and a checksum that is wrong.
	coment := []byte{recCOMENT, 0x09, 0x00, 0x00, 0xa3, 0x05, 'c', 'g', 'e', 't', 's', 0x72}
	withComent := append(append(append([]byte(nil), raw[:theadr]...), coment...), raw[theadr:]...)
	if _, err := Parse(withComent); err != nil {
		t.Fatalf("a wrong COMENT checksum: %v", err)
	}
	// Any other record is still checked.
	bad := append([]byte(nil), withComent...)
	bad[4] ^= 0x01
	if _, err := Parse(bad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for a bad THEADR checksum, got %v", err)
	}
}

func TestOnlyALibraryModuleCommentSkipsTheChecksum(t *testing.T) {
	raw := x86fixture.OMF(twoFuncs)
	const theadr = 10
	other := []byte{recCOMENT, 0x09, 0x00, 0x00, 0xa0, 0x05, 'c', 'g', 'e', 't', 's', 0x72} // an import comment, class 0xa0
	bad := append(append(append([]byte(nil), raw[:theadr]...), other...), raw[theadr:]...)
	if _, err := Parse(bad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for another comment class, got %v", err)
	}
}
