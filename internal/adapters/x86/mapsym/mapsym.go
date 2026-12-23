// Package mapsym reads a Microsoft MAPSYM symbol file (.SYM), the public symbols of a 16-bit program by segment number and
// offset. A 16-bit gate resolves every call and global a compiled function refers to through it.
//
// The file starts with a header that gives the number of segments (at offset 10) and the paragraph of the first segment
// definition (at 12). Each definition holds the paragraph of the next (at 0), its symbol count (2), the offset of its table
// of symbol offsets (4), the segment number (6) and its name (a length byte at 20). A symbol is a 16-bit offset and a name.
package mapsym

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrCorrupt reports a file that does not hold what its own offsets say.
var ErrCorrupt = errors.New("mapsym: corrupt file")

// maxSegments bounds the chain of segment definitions.
const maxSegments = 4096

// Symbol is one public symbol.
type Symbol struct {
	Segment     uint16
	Offset      uint16
	SegmentName string
	Name        string
}

// Parse reads every symbol of every segment, in file order.
func Parse(data []byte) ([]Symbol, error) {
	if len(data) < 16 {
		return nil, fmt.Errorf("%w: %d bytes is shorter than the header", ErrCorrupt, len(data))
	}
	count := int(binary.LittleEndian.Uint16(data[10:]))
	at := int(binary.LittleEndian.Uint16(data[12:])) * 16
	if count > maxSegments {
		return nil, fmt.Errorf("%w: %d segments", ErrCorrupt, count)
	}
	seen := map[int]bool{}
	var out []Symbol
	for i := 0; i < count && at != 0; i++ {
		if seen[at] {
			return nil, fmt.Errorf("%w: the segment chain loops at 0x%x", ErrCorrupt, at)
		}
		seen[at] = true
		if at+21 > len(data) {
			return nil, fmt.Errorf("%w: segment definition at 0x%x is past the end", ErrCorrupt, at)
		}
		next := int(binary.LittleEndian.Uint16(data[at:])) * 16
		n := int(binary.LittleEndian.Uint16(data[at+2:]))
		table := at + int(binary.LittleEndian.Uint16(data[at+4:]))
		number := binary.LittleEndian.Uint16(data[at+6:])
		name, ok := pstring(data, at+20)
		if !ok {
			return nil, fmt.Errorf("%w: segment name at 0x%x", ErrCorrupt, at+20)
		}
		if table+2*n > len(data) {
			return nil, fmt.Errorf("%w: symbol table of segment %s is past the end", ErrCorrupt, name)
		}
		for k := 0; k < n; k++ {
			p := at + int(binary.LittleEndian.Uint16(data[table+2*k:]))
			if p+3 > len(data) {
				return nil, fmt.Errorf("%w: symbol %d of segment %s is past the end", ErrCorrupt, k, name)
			}
			sym, ok := pstring(data, p+2)
			if !ok {
				return nil, fmt.Errorf("%w: symbol name at 0x%x", ErrCorrupt, p+2)
			}
			out = append(out, Symbol{Segment: number, Offset: binary.LittleEndian.Uint16(data[p:]), SegmentName: name, Name: sym})
		}
		at = next
	}
	return out, nil
}

// Index maps each name to its symbol. A name defined more than once is left out: it cannot resolve a reference.
func Index(syms []Symbol) map[string]Symbol {
	out := make(map[string]Symbol, len(syms))
	twice := map[string]bool{}
	for _, s := range syms {
		if _, dup := out[s.Name]; dup {
			twice[s.Name] = true
		}
		out[s.Name] = s
	}
	for n := range twice {
		delete(out, n)
	}
	return out
}

// pstring reads a string that starts with its length byte.
func pstring(data []byte, at int) (string, bool) {
	if at >= len(data) || at+1+int(data[at]) > len(data) {
		return "", false
	}
	return string(data[at+1 : at+1+int(data[at])]), true
}
