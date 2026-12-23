package x86fixture

import "encoding/binary"

// NE relocation source types and target flags, as a 16-bit Windows program stores them.
const (
	NESourceLowByte = 0
	NESourceSegment = 2
	NESourcePointer = 3
	NESourceOffset  = 5

	NETargetInternal = 0
	NETargetOrdinal  = 1
	NETargetName     = 2
	NEAdditive       = 4
)

// NEReloc is one relocation record. Sites are the offsets it applies to: a chain when the record is not additive (each
// site's word holds the next site, the last holds 0xffff), a single site when it is. Target1 and Target2 are the record's
// target words: for an internal target the segment number (0xff for a movable segment) and the offset (or, when movable, the
// entry ordinal); for an import the module index and the ordinal or the offset of the name in the imported-names table.
type NEReloc struct {
	Source, Flags    byte
	Sites            []uint16
	Target1, Target2 uint16
}

// NESegment is one segment of the program.
type NESegment struct {
	Code   bool
	Data   []byte
	Relocs []NEReloc
}

// NEEntry is one entry of a movable bundle in the entry table: a segment and an offset, numbered from ordinal 1.
type NEEntry struct {
	Segment byte
	Offset  uint16
}

// NE builds a 16-bit Windows program (a new executable): an MZ stub pointing at the NE header, the segment table, the module
// reference and imported-names tables, the entry table (one movable bundle), and each segment's data, at 16-byte sectors,
// followed by its relocation records. modules are the imported modules' names; names are further imported names, written
// after them in the imported-names table in order.
func NE(segs []NESegment, entries []NEEntry, modules, names []string) []byte {
	const ne = 0x40
	out := make([]byte, ne+0x40)
	copy(out, "MZ")
	binary.LittleEndian.PutUint32(out[0x3c:], ne)
	copy(out[ne:], "NE")
	h := func(off int, v int) { binary.LittleEndian.PutUint16(out[ne+off:], low16(v)) }

	segTable := len(out)
	out = append(out, make([]byte, 8*len(segs))...)
	modTable := len(out)
	out = append(out, make([]byte, 2*len(modules))...)
	impTable := len(out)
	out = append(out, 0)
	for i, m := range modules {
		binary.LittleEndian.PutUint16(out[modTable+2*i:], low16(len(out)-impTable))
		out = append(out, OMFName(m)...)
	}
	for _, n := range names {
		out = append(out, OMFName(n)...)
	}
	entryTable := len(out)
	if len(entries) > 0 {
		out = append(out, low8(len(entries)), 0xff)
		for _, e := range entries {
			out = append(out, 0, 0xcd, 0x3f, e.Segment)
			out = binary.LittleEndian.AppendUint16(out, e.Offset)
		}
	}
	out = append(out, 0)
	h(0x04, entryTable-ne)
	h(0x06, len(out)-entryTable)
	for i, s := range segs {
		if !s.Code {
			h(0x0e, i+1) // the first data segment is DGROUP
			break
		}
	}
	h(0x1c, len(segs))
	h(0x1e, len(modules))
	h(0x22, segTable-ne)
	h(0x24, impTable-ne)
	h(0x26, impTable-ne)
	h(0x28, modTable-ne)
	h(0x2a, impTable-ne)
	h(0x32, 4)

	for i, s := range segs {
		for len(out)%16 != 0 {
			out = append(out, 0)
		}
		data := append([]byte(nil), s.Data...)
		for _, r := range s.Relocs {
			if r.Flags&NEAdditive != 0 {
				continue
			}
			for k, site := range r.Sites {
				next := uint16(0xffff)
				if k+1 < len(r.Sites) {
					next = r.Sites[k+1]
				}
				binary.LittleEndian.PutUint16(data[site:], next)
			}
		}
		flags := 0
		if !s.Code {
			flags |= 1
		}
		if len(s.Relocs) > 0 {
			flags |= 0x100
		}
		e := segTable + 8*i
		binary.LittleEndian.PutUint16(out[e:], low16(len(out)/16))
		binary.LittleEndian.PutUint16(out[e+2:], low16(len(data)))
		binary.LittleEndian.PutUint16(out[e+4:], low16(flags))
		binary.LittleEndian.PutUint16(out[e+6:], low16(len(data)))
		out = append(out, data...)
		if len(s.Relocs) > 0 {
			out = binary.LittleEndian.AppendUint16(out, low16(len(s.Relocs)))
			for _, r := range s.Relocs {
				out = append(out, r.Source, r.Flags)
				out = binary.LittleEndian.AppendUint16(out, r.Sites[0])
				out = binary.LittleEndian.AppendUint16(out, r.Target1)
				out = binary.LittleEndian.AppendUint16(out, r.Target2)
			}
		}
	}
	return out
}
