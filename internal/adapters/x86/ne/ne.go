// Package ne reads a 16-bit Windows program (a new executable, NE): its segments, with their bytes, and the relocation
// records the loader applies to them. A 16-bit gate compares a function's bytes inside one segment and resolves each fixup
// site through these records.
//
// At a relocation site the file does not hold the value the loader writes. Unless the record is additive, the site's word
// is the offset of the next site of the same record (a chain ending in 0xffff), so every site of the chain is listed here
// with the record's target. A target in a movable segment is named by its entry-table ordinal; the entry table gives the
// segment and offset, and Reloc carries both.
package ne

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrNotNE reports a file that is not a new executable. ErrCorrupt reports one whose tables are not what they say.
var (
	ErrNotNE   = errors.New("ne: not a 16-bit Windows program")
	ErrCorrupt = errors.New("ne: corrupt program")
)

// Source is what the loader writes at a site.
type Source int

// The relocation source types.
const (
	SourceLowByte Source = 0
	SourceSegment Source = 2
	SourcePointer Source = 3
	SourceOffset  Source = 5
)

// TargetKind says what a relocation points at.
type TargetKind int

// The relocation target kinds.
const (
	TargetInternal TargetKind = 0
	TargetOrdinal  TargetKind = 1
	TargetName     TargetKind = 2
	TargetOSFixup  TargetKind = 3
)

// Reloc is the relocation that applies to one site.
type Reloc struct {
	Source Source
	Kind   TargetKind
	// Additive: the loader adds the target to the bytes at the site, which then hold a real value, not a chain link.
	Additive bool
	// Segment and Offset are an internal target; Entry is the entry ordinal it came from when the segment is movable.
	Segment, Offset, Entry uint16
	// Module, with Ordinal or Name, is an imported target.
	Module  string
	Ordinal uint16
	Name    string
}

// Segment is one segment of the program, numbered from 1.
type Segment struct {
	Number int
	Code   bool
	Data   []byte
	// Relocs maps each site, an offset in Data, to the relocation that applies to it.
	Relocs map[uint16]Reloc
}

// Image is a parsed program.
type Image struct {
	Segments []Segment
	// AutoData is the number of the automatic data segment, DGROUP: the one DS addresses. 0 when the program has none.
	AutoData int
	// Modules are the names in the module reference table, the DLLs the program imports from, in table order.
	Modules []string
}

const (
	maxSegments = 1024
	maxModules  = 1024
	maxChain    = 0x8000
)

// Parse reads the program's segments and relocations.
func Parse(data []byte) (*Image, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, ErrNotNE
	}
	ne := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if ne < 0x40 || ne > len(data)-0x40 || data[ne] != 'N' || data[ne+1] != 'E' {
		return nil, ErrNotNE
	}
	w := func(off int) int { return int(binary.LittleEndian.Uint16(data[off:])) }
	count, modCount := w(ne+0x1c), w(ne+0x1e)
	segTable, modTable, impTable := ne+w(ne+0x22), ne+w(ne+0x28), ne+w(ne+0x2a)
	entryTable, entryLen, shift := ne+w(ne+0x04), w(ne+0x06), w(ne+0x32)
	if count > maxSegments || modCount > maxModules || shift > 16 {
		return nil, fmt.Errorf("%w: %d segments, %d modules, alignment shift %d", ErrCorrupt, count, modCount, shift)
	}
	if segTable+8*count > len(data) || modTable+2*modCount > len(data) || entryTable+entryLen > len(data) {
		return nil, fmt.Errorf("%w: a table is past the end", ErrCorrupt)
	}
	modules := make([]string, modCount)
	for i := range modules {
		s, ok := pstring(data, impTable+w(modTable+2*i))
		if !ok {
			return nil, fmt.Errorf("%w: module name %d", ErrCorrupt, i+1)
		}
		modules[i] = s
	}
	entries, err := readEntries(data[entryTable : entryTable+entryLen])
	if err != nil {
		return nil, err
	}

	img := &Image{Segments: make([]Segment, count), AutoData: w(ne + 0x0e), Modules: modules}
	if img.AutoData > count {
		return nil, fmt.Errorf("%w: automatic data segment %d of %d", ErrCorrupt, img.AutoData, count)
	}
	for k := 0; k < count; k++ {
		e := segTable + 8*k
		sector, length, flags := w(e), w(e+2), w(e+4)
		if length == 0 && sector != 0 {
			length = 0x10000
		}
		base := sector << shift
		seg := Segment{Number: k + 1, Code: flags&1 == 0, Relocs: map[uint16]Reloc{}}
		if sector != 0 {
			if base+length > len(data) {
				return nil, fmt.Errorf("%w: segment %d is past the end", ErrCorrupt, k+1)
			}
			seg.Data = data[base : base+length]
		}
		if flags&0x100 != 0 && sector != 0 {
			if err := readRelocs(data, base+length, &seg, modules, impTable, entries); err != nil {
				return nil, err
			}
		}
		img.Segments[k] = seg
	}
	return img, nil
}

type entry struct{ segment, offset uint16 }

// readEntries reads the entry table: bundles of a count and a type (0 unused, 0xff movable, otherwise a fixed segment).
func readEntries(t []byte) (map[uint16]entry, error) {
	out := map[uint16]entry{}
	ordinal := uint16(1)
	for p := 0; p < len(t); {
		n := int(t[p])
		if n == 0 {
			break
		}
		if p+2 > len(t) {
			return nil, fmt.Errorf("%w: entry table bundle", ErrCorrupt)
		}
		typ := t[p+1]
		p += 2
		size := 3
		switch typ {
		case 0:
			ordinal += uint16(n) //nolint:gosec // G115: n is a byte
			continue
		case 0xff:
			size = 6
		}
		if p+n*size > len(t) {
			return nil, fmt.Errorf("%w: entry table bundle of %d entries", ErrCorrupt, n)
		}
		for i := 0; i < n; i++ {
			e := t[p+i*size:]
			if typ == 0xff {
				out[ordinal] = entry{uint16(e[3]), binary.LittleEndian.Uint16(e[4:])}
			} else {
				out[ordinal] = entry{uint16(typ), binary.LittleEndian.Uint16(e[1:])}
			}
			ordinal++
		}
		p += n * size
	}
	return out, nil
}

// readRelocs reads the relocation block that follows a segment's data and lists every site of every chain.
func readRelocs(data []byte, at int, seg *Segment, modules []string, impTable int, entries map[uint16]entry) error {
	if at+2 > len(data) {
		return fmt.Errorf("%w: relocations of segment %d are past the end", ErrCorrupt, seg.Number)
	}
	n := int(binary.LittleEndian.Uint16(data[at:]))
	if at+2+8*n > len(data) {
		return fmt.Errorf("%w: %d relocations of segment %d are past the end", ErrCorrupt, n, seg.Number)
	}
	for i := 0; i < n; i++ {
		r := data[at+2+8*i:]
		site := binary.LittleEndian.Uint16(r[2:])
		t1, t2 := binary.LittleEndian.Uint16(r[4:]), binary.LittleEndian.Uint16(r[6:])
		rel := Reloc{Source: Source(r[0]), Kind: TargetKind(r[1] & 3), Additive: r[1]&4 != 0}
		switch rel.Kind {
		case TargetInternal:
			if t1&0xff == 0xff {
				e, ok := entries[t2]
				if !ok {
					return fmt.Errorf("%w: segment %d relocation names entry %d, which does not exist", ErrCorrupt, seg.Number, t2)
				}
				rel.Segment, rel.Offset, rel.Entry = e.segment, e.offset, t2
			} else {
				rel.Segment, rel.Offset = t1&0xff, t2
			}
		case TargetOrdinal, TargetName:
			if t1 < 1 || int(t1) > len(modules) {
				return fmt.Errorf("%w: segment %d relocation names module %d", ErrCorrupt, seg.Number, t1)
			}
			rel.Module = modules[t1-1]
			if rel.Kind == TargetOrdinal {
				rel.Ordinal = t2
			} else {
				name, ok := pstring(data, impTable+int(t2))
				if !ok {
					return fmt.Errorf("%w: imported name at %d", ErrCorrupt, t2)
				}
				rel.Name = name
			}
		}
		if err := chain(seg, site, rel); err != nil {
			return err
		}
	}
	return nil
}

// chain lists every site of one record: one site when additive, else each site's word leads to the next until 0xffff.
func chain(seg *Segment, site uint16, rel Reloc) error {
	for k := 0; ; k++ {
		if k > maxChain {
			return fmt.Errorf("%w: a relocation chain in segment %d does not end", ErrCorrupt, seg.Number)
		}
		if int(site)+2 > len(seg.Data) {
			return fmt.Errorf("%w: relocation site 0x%x is outside segment %d", ErrCorrupt, site, seg.Number)
		}
		if _, dup := seg.Relocs[site]; dup {
			return fmt.Errorf("%w: relocation site 0x%x of segment %d is listed twice", ErrCorrupt, site, seg.Number)
		}
		seg.Relocs[site] = rel
		if rel.Additive {
			return nil
		}
		next := binary.LittleEndian.Uint16(seg.Data[site:])
		if next == 0xffff {
			return nil
		}
		site = next
	}
}

// Bytes returns n bytes of segment number at offset.
func (img *Image) Bytes(number, offset, n int) ([]byte, error) {
	if number < 1 || number > len(img.Segments) {
		return nil, fmt.Errorf("ne: no segment %d", number)
	}
	d := img.Segments[number-1].Data
	if offset < 0 || n < 0 || offset+n > len(d) {
		return nil, fmt.Errorf("ne: %d bytes at %d:%04x are outside the segment", n, number, offset)
	}
	return d[offset : offset+n], nil
}

// ReadAt returns n bytes at a linear address: the segment number in the high half and the offset in the low half
// (segment<<16 | offset), the form gate.Function.Address and the .SYM symbols use. It has the signature of pe.Image.ReadAt,
// so code that reads a target through a function value takes either program kind.
func (img *Image) ReadAt(linear uint32, n int) ([]byte, error) {
	return img.Bytes(int(linear>>16), int(linear&0xffff), n)
}

// Contains reports whether the linear address (segment<<16 | offset) lies inside a segment's data.
func (img *Image) Contains(linear uint32) bool {
	number := int(linear >> 16)
	if number < 1 || number > len(img.Segments) {
		return false
	}
	return int(linear&0xffff) < len(img.Segments[number-1].Data)
}

// pstring reads a string that starts with its length byte.
func pstring(data []byte, at int) (string, bool) {
	if at < 0 || at >= len(data) || at+1+int(data[at]) > len(data) {
		return "", false
	}
	return string(data[at+1 : at+1+int(data[at])]), true
}
