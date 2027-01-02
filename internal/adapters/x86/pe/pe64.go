package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	machineAMD64  = 0x8664
	magicPE32Plus = 0x20b
)

// ErrNotPE32Plus marks a file that is not a 64-bit AMD64 PE32+ image.
var ErrNotPE32Plus = errors.New("not a PE32+ AMD64 image")

// Section64 is one entry of a PE32+ section table.
type Section64 struct {
	// Name is the section name.
	Name string
	// VA is the virtual address of the first byte (image base plus RVA).
	VA uint64
	// VirtualSize is the size in memory.
	VirtualSize uint32
	// RawOffset and RawSize locate the section's bytes in the file.
	RawOffset, RawSize uint32
	// Characteristics are the section's flags (IMAGE_SCN_*).
	Characteristics uint32
}

// Image64 is a parsed PE32+ AMD64 image.
type Image64 struct {
	// Base is the preferred 64-bit image base.
	Base uint64
	// Entry is the virtual address of the entry point, or 0 when the image names none.
	Entry uint64
	// SectionAlignment is the alignment of sections in memory.
	SectionAlignment uint32
	// ExportRVA and ExportSize locate the export directory; both are 0 when the image has none.
	ExportRVA, ExportSize uint32
	// ImportRVA and ImportSize locate the import directory; both are 0 when the image has none.
	ImportRVA, ImportSize uint32
	// ExceptionRVA and ExceptionSize locate the exception (.pdata) directory; both are 0 when the image has none.
	ExceptionRVA, ExceptionSize uint32
	// RelocRVA and RelocSize locate the base relocation directory; both are 0 when the image has none.
	RelocRVA, RelocSize uint32
	// TLSRVA and TLSSize locate the TLS directory; both are 0 when the image has none.
	TLSRVA, TLSSize uint32
	// Sections are the section table entries in file order.
	Sections []Section64
	data     []byte
}

// ParsePE32Plus reads the headers of a PE32+ AMD64 image held in memory.
func ParsePE32Plus(data []byte) (*Image64, error) {
	le := binary.LittleEndian
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("%w: it does not start with MZ", ErrNotPE32Plus)
	}
	pe := uint64(le.Uint32(data[0x3c:]))
	if pe+24 > uint64(len(data)) || string(data[pe:pe+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("%w: no PE signature (a DOS program?)", ErrNotPE32Plus)
	}
	if m := le.Uint16(data[pe+4:]); m != machineAMD64 {
		return nil, fmt.Errorf("%w: machine is %#x, want 0x8664", ErrNotPE32Plus, m)
	}
	n := int(le.Uint16(data[pe+6:]))
	optSize := uint64(le.Uint16(data[pe+20:]))
	opt := pe + 24
	if optSize < 60 || opt+optSize > uint64(len(data)) {
		return nil, fmt.Errorf("%w: the optional header is cut off", ErrNotPE32Plus)
	}
	if magic := le.Uint16(data[opt:]); magic != magicPE32Plus {
		return nil, fmt.Errorf("%w: optional header magic is %#x, want 0x20b (PE32+)", ErrNotPE32Plus, magic)
	}
	if n > maxSections {
		return nil, fmt.Errorf("%w: %d sections", ErrNotPE32Plus, n)
	}
	table := opt + optSize
	if table+uint64(n)*40 > uint64(len(data)) {
		return nil, fmt.Errorf("%w: the section table is cut off", ErrNotPE32Plus)
	}
	img := &Image64{
		Base:             le.Uint64(data[opt+24:]),
		SectionAlignment: le.Uint32(data[opt+32:]),
		data:             data,
	}
	if entry := uint64(le.Uint32(data[opt+16:])); entry != 0 {
		if entry > ^uint64(0)-img.Base {
			return nil, fmt.Errorf("%w: entry point overflows 64-bit address space", ErrNotPE32Plus)
		}
		img.Entry = img.Base + entry
	}
	// In PE32+, NumberOfRvaAndSizes sits at opt+108 and the data directory array begins at opt+112.
	const numDirsOff = 108
	const dirsOff = 112
	if optSize >= dirsOff {
		nDirs := le.Uint32(data[opt+numDirsOff:])
		readDir := func(idx uint32) (uint32, uint32) {
			off := dirsOff + uint64(idx)*8
			if nDirs <= idx || optSize < off+8 {
				return 0, 0
			}
			return le.Uint32(data[opt+off:]), le.Uint32(data[opt+off+4:])
		}
		img.ExportRVA, img.ExportSize = readDir(0)
		img.ImportRVA, img.ImportSize = readDir(1)
		img.ExceptionRVA, img.ExceptionSize = readDir(3)
		img.RelocRVA, img.RelocSize = readDir(5)
		img.TLSRVA, img.TLSSize = readDir(9)
	}
	for i := 0; i < n; i++ {
		h := data[table+uint64(i)*40:]
		name := h[:8]
		end := 0
		for end < 8 && name[end] != 0 {
			end++
		}
		rva := uint64(le.Uint32(h[12:]))
		if rva > ^uint64(0)-img.Base {
			return nil, fmt.Errorf("%w: section %q virtual address overflows", ErrNotPE32Plus, string(name[:end]))
		}
		img.Sections = append(img.Sections, Section64{
			Name:            string(name[:end]),
			VA:              img.Base + rva,
			VirtualSize:     le.Uint32(h[8:]),
			RawSize:         le.Uint32(h[16:]),
			RawOffset:       le.Uint32(h[20:]),
			Characteristics: le.Uint32(h[36:]),
		})
	}
	return img, nil
}

// ReadAt returns n bytes starting at virtual address va. The whole range must lie inside the file-backed bytes of one
// section; anything else (zero-fill, a gap, past the end) is an error, so a short read never compares as a match.
func (img *Image64) ReadAt(va uint64, n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("pe: negative length %d", n)
	}
	start, err := img.locate(va, n)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), img.data[start:start+n]...), nil
}

// Contains reports whether va lies inside the virtual extent of a section: the larger of its virtual and raw sizes, so the
// zero-filled tail of a data section (the BSS) counts. It says nothing about whether the bytes are in the file; ReadAt does.
func (img *Image64) Contains(va uint64) bool {
	for _, s := range img.Sections {
		size := uint64(s.VirtualSize)
		if uint64(s.RawSize) > size {
			size = uint64(s.RawSize)
		}
		if va >= s.VA && va-s.VA < size {
			return true
		}
	}
	return false
}

// FileOffset returns the offset in the file of the n bytes starting at virtual address va, with the same rule as ReadAt:
// the range must lie inside the file-backed bytes of one section. n must be at least 1.
func (img *Image64) FileOffset(va uint64, n int) (int, error) {
	if n < 1 {
		return 0, fmt.Errorf("pe: length %d is not positive", n)
	}
	return img.locate(va, n)
}

// locate maps a virtual address range of n bytes (n is not negative) to a file offset, or explains why it cannot.
func (img *Image64) locate(va uint64, n int) (int, error) {
	un := uint64(n)
	dataLen := uint64(len(img.data))
	for _, s := range img.Sections {
		size := uint64(s.RawSize)
		if s.VirtualSize != 0 && uint64(s.VirtualSize) < size {
			size = uint64(s.VirtualSize)
		}
		if va < s.VA || va-s.VA >= size {
			continue
		}
		off := va - s.VA
		if un > size-off {
			return 0, fmt.Errorf("pe: %d bytes at %#x run past the end of section %q", n, va, s.Name)
		}
		start := uint64(s.RawOffset) + off
		if start < uint64(s.RawOffset) || start > dataLen || un > dataLen-start {
			return 0, fmt.Errorf("pe: section %q is cut off in the file", s.Name)
		}
		return int(start), nil
	}
	return 0, fmt.Errorf("pe: address %#x is not inside the file data of any section", va)
}
