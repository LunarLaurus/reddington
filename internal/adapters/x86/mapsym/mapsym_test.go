package mapsym

import (
	"encoding/binary"
	"testing"
)

type seg struct {
	number uint16
	name   string
	syms   []Symbol
}

// build writes a .SYM file: a header naming the segment count and the paragraph of the first segment definition, then one
// definition per segment, each on a paragraph boundary, holding its name, its symbols and the table of their offsets.
func build(segs []seg) []byte {
	out := make([]byte, 16)
	binary.LittleEndian.PutUint16(out[10:], uint16(len(segs)))
	binary.LittleEndian.PutUint16(out[12:], 1)
	for i, s := range segs {
		start := len(out)
		def := make([]byte, 21, 64)
		binary.LittleEndian.PutUint16(def[2:], uint16(len(s.syms)))
		binary.LittleEndian.PutUint16(def[6:], s.number)
		def[20] = byte(len(s.name))
		def = append(def, s.name...)
		var offsets []int
		for _, sym := range s.syms {
			offsets = append(offsets, len(def))
			def = binary.LittleEndian.AppendUint16(def, sym.Offset)
			def = append(def, byte(len(sym.Name)))
			def = append(def, sym.Name...)
		}
		binary.LittleEndian.PutUint16(def[4:], uint16(len(def)))
		for _, o := range offsets {
			def = binary.LittleEndian.AppendUint16(def, uint16(o))
		}
		for len(def)%16 != 0 {
			def = append(def, 0)
		}
		if i+1 < len(segs) {
			binary.LittleEndian.PutUint16(def[0:], uint16((start+len(def))/16))
		}
		out = append(out, def...)
	}
	return out
}

func TestEverySymbolOfEverySegmentIsRead(t *testing.T) {
	raw := build([]seg{
		{1, "MAIN_TEXT", []Symbol{{Offset: 0x96ac, Name: "_DoShiftHelp"}, {Offset: 0x9714, Name: "_ABS"}}},
		{10, "DGROUP", []Symbol{{Offset: 0x36, Name: "_captureWnd"}}},
	})
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []Symbol{
		{Segment: 1, Offset: 0x96ac, SegmentName: "MAIN_TEXT", Name: "_DoShiftHelp"},
		{Segment: 1, Offset: 0x9714, SegmentName: "MAIN_TEXT", Name: "_ABS"},
		{Segment: 10, Offset: 0x36, SegmentName: "DGROUP", Name: "_captureWnd"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("symbol %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	m := Index(got)
	if s, ok := m["_ABS"]; !ok || s.Segment != 1 || s.Offset != 0x9714 {
		t.Errorf("index _ABS = %+v, %v", s, ok)
	}
}

func TestADuplicateNameIsAmbiguousInTheIndex(t *testing.T) {
	m := Index([]Symbol{{Segment: 1, Offset: 2, Name: "_x"}, {Segment: 2, Offset: 4, Name: "_x"}, {Segment: 3, Name: "_y"}})
	if _, ok := m["_x"]; ok {
		t.Error("a name defined twice must not resolve")
	}
	if _, ok := m["_y"]; !ok {
		t.Error("_y is unique")
	}
}

func TestDamagedFilesGiveErrorsNotPanics(t *testing.T) {
	raw := build([]seg{{1, "A", []Symbol{{Offset: 1, Name: "_a"}}}, {2, "B", []Symbol{{Offset: 2, Name: "_b"}}}})
	for n := 0; n < len(raw); n++ {
		_, _ = Parse(raw[:n])
	}
	for i := range raw {
		for _, v := range []byte{0x00, 0xff, 0x7f} {
			b := append([]byte(nil), raw...)
			b[i] = v
			_, _ = Parse(b)
		}
	}
	if _, err := Parse(raw[:8]); err == nil {
		t.Error("a file shorter than its header must fail")
	}
}

func TestALoopingChainIsRefused(t *testing.T) {
	raw := build([]seg{{1, "A", nil}, {2, "B", nil}})
	binary.LittleEndian.PutUint16(raw[10:], 500) // claims many segments
	second := int(binary.LittleEndian.Uint16(raw[16:])) * 16
	binary.LittleEndian.PutUint16(raw[second:], 1) // the second points back at the first
	if _, err := Parse(raw); err == nil {
		t.Error("a chain that loops must fail")
	}
}
