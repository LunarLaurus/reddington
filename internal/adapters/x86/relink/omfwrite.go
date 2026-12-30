package relink

import "encoding/binary"

// The object records a piece needs, written as the Relocatable Object Module Format specification gives them.
const (
	recTHEADR  = 0x80
	recCOMENT  = 0x88
	recMODEND  = 0x8a
	recEXTDEF  = 0x8c
	recPUBDEF  = 0x91 // 32-bit offsets
	recLNAMES  = 0x96
	recSEGDEF  = 0x99 // 32-bit length
	recGRPDEF  = 0x9a
	recFIXUPP  = 0x9d // 32-bit
	recLEDATA  = 0xa1 // 32-bit offset
	segBytePub = 0x29 // byte aligned, public, 32-bit
)

// record frames a record: type, length, body and the checksum that makes the bytes add up to zero.
func record(kind byte, body []byte) []byte {
	out := binary.LittleEndian.AppendUint16([]byte{kind}, uint16(len(body)+1)) //nolint:gosec // G115: records are below 64 KiB
	out = append(out, body...)
	sum := byte(0)
	for _, b := range out {
		sum += b
	}
	return append(out, -sum)
}

// index writes an OMF index: one byte below 128, two up to 32767, which is more than one object here ever lists.
func index(out []byte, i int) []byte {
	if i < 0x80 {
		return append(out, byte(i)) //nolint:gosec // G115: below 128
	}
	return append(out, byte(0x80|i>>8), byte(i&0xff)) //nolint:gosec // G115: the two bytes of the index
}

// counted writes a name behind its length byte. A name an object gives is never longer than the byte holds.
func counted(out []byte, s string) []byte {
	s = s[:min(len(s), 255)]
	return append(append(out, byte(len(s))), s...) //nolint:gosec // G115: cut to 255 above
}

func theadr(name string) []byte { return record(recTHEADR, counted(nil, name[:min(len(name), 255)])) }

func lnames(names ...string) []byte {
	var b []byte
	for _, n := range names {
		b = counted(b, n)
	}
	return record(recLNAMES, b)
}

// segdef defines a byte-aligned public 32-bit segment from the indexes of its name and class.
func segdef(length uint32, name, class int) []byte {
	b := binary.LittleEndian.AppendUint32([]byte{segBytePub}, length)
	return record(recSEGDEF, index(index(index(b, name), class), 1))
}

func grpdef(name int, segments ...int) []byte {
	b := index(nil, name)
	for _, s := range segments {
		b = index(append(b, 0xff), s)
	}
	return record(recGRPDEF, b)
}

func extdef(names []string) []byte {
	var b []byte
	for _, n := range names {
		b = append(counted(b, n), 0)
	}
	return record(recEXTDEF, b)
}

type public struct {
	name string
	off  uint32
}

// pubdef names places in the segment with the given index.
func pubdef(segment int, list []public) []byte {
	b := index(index(nil, 0), segment)
	for _, p := range list {
		b = append(binary.LittleEndian.AppendUint32(counted(b, p.name), p.off), 0)
	}
	return record(recPUBDEF, b)
}

// expdef is the comment record that exports a name.
func expdef(name string) []byte {
	return record(recCOMENT, append(counted([]byte{0x40, 0xa0, 0x02, 0x00}, name), 0))
}

func ledata(segment int, off uint32, data []byte) []byte {
	b := binary.LittleEndian.AppendUint32(index(nil, segment), off)
	return record(recLEDATA, append(b, data...))
}

// fixup is one 32-bit offset of the last data record. It targets the segment or the external with the given index.
type fixup struct {
	// at is the place in the data record, below 1024.
	at       int
	relative bool
	external bool
	target   int
}

func fixupp(list []fixup) []byte {
	var b []byte
	for _, f := range list {
		mode := 1 // segment-relative
		if f.relative {
			mode = 0
		}
		locat := 0x80 | mode<<6 | 9<<2 | f.at>>8 // location 9: a 32-bit offset
		method := 0                              // target: a segment, without displacement
		if f.external {
			method = 2
		}
		// frame: that of the target (F5); no displacement (P).
		// G115: a record holds at most 1024 bytes of data, so locat is two high bits of an offset over its flags.
		b = index(append(b, byte(locat), byte(f.at&0xff), byte(0x50|0x04|method)), f.target) //nolint:gosec
	}
	return record(recFIXUPP, b)
}

// modend ends a module; with start the program begins at the first byte of segment 1, in the frame of group 1.
func modend(start bool) []byte {
	if start {
		return record(recMODEND, []byte{0xc1, 0x10, 1, 1, 0, 0})
	}
	return record(recMODEND, []byte{0})
}
