package x86fixture

import (
	"encoding/binary"
	"sort"
)

// SymSegment is one segment of a MAPSYM file: its number, its name and its symbols by name.
type SymSegment struct {
	Number  uint16
	Name    string
	Symbols map[string]uint16
}

// MapSym writes a Microsoft MAPSYM (.SYM) file holding the segments, each definition on a paragraph boundary, symbols in
// name order.
func MapSym(segs []SymSegment) []byte {
	out := make([]byte, 16)
	binary.LittleEndian.PutUint16(out[10:], low16(len(segs)))
	binary.LittleEndian.PutUint16(out[12:], 1)
	for i, s := range segs {
		start := len(out)
		def := make([]byte, 21, 64)
		binary.LittleEndian.PutUint16(def[2:], low16(len(s.Symbols)))
		binary.LittleEndian.PutUint16(def[6:], s.Number)
		def[20] = low8(len(s.Name))
		def = append(def, s.Name...)
		names := make([]string, 0, len(s.Symbols))
		for n := range s.Symbols {
			names = append(names, n)
		}
		sort.Strings(names)
		var offsets []int
		for _, n := range names {
			offsets = append(offsets, len(def))
			def = binary.LittleEndian.AppendUint16(def, s.Symbols[n])
			def = append(def, low8(len(n)))
			def = append(def, n...)
		}
		binary.LittleEndian.PutUint16(def[4:], low16(len(def)))
		for _, o := range offsets {
			def = binary.LittleEndian.AppendUint16(def, low16(o))
		}
		for len(def)%16 != 0 {
			def = append(def, 0)
		}
		if i+1 < len(segs) {
			binary.LittleEndian.PutUint16(def[0:], low16((start+len(def))/16))
		}
		out = append(out, def...)
	}
	return out
}
