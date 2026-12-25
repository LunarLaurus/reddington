package pe

import (
	"encoding/binary"
	"fmt"
)

// The pre-release "PE" layout of early 32-bit DOS-extended programs (the Microsoft C 7.0 passes). The header has the PE
// signature but no machine and no optional header. The offsets below are from the signature, and were read off such files,
// not from documentation.
const (
	earlyEntry    = 0x24 // entry point RVA, image base, image size: three 32-bit words
	earlySections = 0xc4 // records of six words: RVA, virtual size, file offset, file size, flags, 0
	earlyRecord   = 24
	earlyValid    = 0x2000 // set on every section
	earlyWrite    = 0x2    // data; code has earlyExecute instead
	earlyExecute  = 0x4
)

// parseEarly reads the section records and gives them the PE characteristics the rest of the reader tests.
func parseEarly(data []byte, pe uint64) (*Image, error) {
	le := binary.LittleEndian
	n := int(le.Uint16(data[pe+6:]))
	if n < 1 || n > maxSections || pe+earlySections+uint64(n)*earlyRecord > uint64(len(data)) {
		return nil, fmt.Errorf("%w: the early section records are cut off (%d sections)", ErrNotPE32, n)
	}
	entry, base, size := le.Uint32(data[pe+earlyEntry:]), le.Uint32(data[pe+earlyEntry+4:]), le.Uint32(data[pe+earlyEntry+8:])
	img := &Image{Base: base, SectionAlignment: 0x10000, data: data}
	for i := 0; i < n; i++ {
		h := data[pe+earlySections+uint64(i)*earlyRecord:]
		rva, vsize := le.Uint32(h), le.Uint32(h[4:])
		off, raw, flags := le.Uint32(h[8:]), le.Uint32(h[12:]), le.Uint32(h[16:])
		if flags&earlyValid == 0 || rva == 0 || rva >= size || uint64(off)+uint64(raw) > uint64(len(data)) {
			return nil, fmt.Errorf("%w: early section %d is not valid", ErrNotPE32, i)
		}
		s := Section{VA: base + rva, VirtualSize: vsize, RawOffset: off, RawSize: raw}
		switch {
		case flags&earlyExecute != 0:
			s.Name, s.Characteristics = ".text", 0x60000020
		case flags&earlyWrite != 0:
			s.Name, s.Characteristics = ".data", 0xc0000040
		default:
			return nil, fmt.Errorf("%w: early section %d has flags %#x", ErrNotPE32, i, flags)
		}
		img.Sections = append(img.Sections, s)
	}
	if entry != 0 {
		img.Entry = base + entry
	}
	return img, nil
}
