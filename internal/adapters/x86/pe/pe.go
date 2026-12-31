// Package pe is a minimal reader for 32-bit x86 Windows PE images. It reads the section table and the image base, and
// serves bytes by virtual address. Anything that is not PE32 for i386 is refused.
package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	machineI386 = 0x14c
	magicPE32   = 0x10b
	maxSections = 96
)

// ErrNotPE32 marks a file that is not a 32-bit x86 PE image.
var ErrNotPE32 = errors.New("not a PE32 i386 image")

// Section is one entry of the section table.
type Section struct {
	// Name is the section name.
	Name string
	// VA is the virtual address of the first byte (image base plus RVA).
	VA uint32
	// VirtualSize is the size in memory.
	VirtualSize uint32
	// RawOffset and RawSize locate the section's bytes in the file.
	RawOffset, RawSize uint32
	// Characteristics are the section's flags (IMAGE_SCN_*).
	Characteristics uint32
}

// Image is a parsed PE32 image.
type Image struct {
	// Base is the preferred image base.
	Base uint32
	// Entry is the virtual address of the entry point, or 0 when the image names none.
	Entry uint32
	// SectionAlignment is the alignment of sections in memory.
	SectionAlignment uint32
	// ImportRVA and ImportSize locate the import directory; both are 0 when the image has none.
	ImportRVA, ImportSize uint32
	// RelocRVA and RelocSize locate the base relocation directory; both are 0 when the image has none.
	RelocRVA, RelocSize uint32
	// Sections are the section table entries in file order.
	Sections []Section
	// ExportRVA and ExportSize locate the export directory; both are 0 when the image has none.
	ExportRVA, ExportSize uint32
	data                  []byte
}

// Parse reads the headers of a PE32 i386 image held in memory.
func Parse(data []byte) (*Image, error) {
	le := binary.LittleEndian
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("%w: it does not start with MZ", ErrNotPE32)
	}
	pe := uint64(le.Uint32(data[0x3c:]))
	if pe+24 > uint64(len(data)) || string(data[pe:pe+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("%w: no PE signature (a DOS program?)", ErrNotPE32)
	}
	if pe+24 <= uint64(len(data)) && le.Uint16(data[pe+4:]) == 0 && le.Uint16(data[pe+20:]) == 0 {
		return parseEarly(data, pe)
	}
	if m := le.Uint16(data[pe+4:]); m != machineI386 {
		return nil, fmt.Errorf("%w: machine is %#x, want 0x14c", ErrNotPE32, m)
	}
	n := int(le.Uint16(data[pe+6:]))
	optSize := uint64(le.Uint16(data[pe+20:]))
	opt := pe + 24
	if optSize < 60 || opt+optSize > uint64(len(data)) {
		return nil, fmt.Errorf("%w: the optional header is cut off", ErrNotPE32)
	}
	if magic := le.Uint16(data[opt:]); magic != magicPE32 {
		return nil, fmt.Errorf("%w: optional header magic is %#x, want 0x10b (PE32)", ErrNotPE32, magic)
	}
	if n > maxSections {
		return nil, fmt.Errorf("%w: %d sections", ErrNotPE32, n)
	}
	table := opt + optSize
	if table+uint64(n)*40 > uint64(len(data)) {
		return nil, fmt.Errorf("%w: the section table is cut off", ErrNotPE32)
	}
	img := &Image{Base: le.Uint32(data[opt+28:]), SectionAlignment: le.Uint32(data[opt+32:]), data: data}
	if entry := le.Uint32(data[opt+16:]); entry != 0 {
		img.Entry = img.Base + entry
	}
	const exportDir = 96 // the first data directory
	if optSize >= exportDir+8 && le.Uint32(data[opt+92:]) >= 1 {
		img.ExportRVA, img.ExportSize = le.Uint32(data[opt+exportDir:]), le.Uint32(data[opt+exportDir+4:])
	}
	const importDir = 96 + 8 // the second data directory
	if optSize >= importDir+8 && le.Uint32(data[opt+92:]) >= 2 {
		img.ImportRVA, img.ImportSize = le.Uint32(data[opt+importDir:]), le.Uint32(data[opt+importDir+4:])
	}
	const relocDir = 96 + 5*8 // the sixth data directory
	if optSize >= relocDir+8 && le.Uint32(data[opt+92:]) >= 6 {
		img.RelocRVA, img.RelocSize = le.Uint32(data[opt+relocDir:]), le.Uint32(data[opt+relocDir+4:])
	}
	for i := 0; i < n; i++ {
		h := data[table+uint64(i)*40:]
		name := h[:8]
		end := 0
		for end < 8 && name[end] != 0 {
			end++
		}
		img.Sections = append(img.Sections, Section{
			Name:            string(name[:end]),
			VA:              img.Base + le.Uint32(h[12:]),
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
func (img *Image) ReadAt(va uint32, n int) ([]byte, error) {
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
func (img *Image) Contains(va uint32) bool {
	for _, s := range img.Sections {
		size := s.VirtualSize
		if s.RawSize > size {
			size = s.RawSize
		}
		if va >= s.VA && va-s.VA < size {
			return true
		}
	}
	return false
}

// InitialisedData reports whether the n bytes (n at least 1) at va are file-backed bytes of one section that holds initialised
// data and is not code: the section carries IMAGE_SCN_CNT_INITIALIZED_DATA and neither IMAGE_SCN_CNT_CODE nor
// IMAGE_SCN_MEM_EXECUTE. Zero-fill (the BSS) and code are both refused.
func (img *Image) InitialisedData(va uint32, n int) bool {
	if n < 1 {
		return false
	}
	if _, err := img.locate(va, n); err != nil {
		return false
	}
	for _, s := range img.Sections {
		size := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < size {
			size = s.VirtualSize
		}
		if va >= s.VA && va-s.VA < size {
			const code, initialised, execute = 0x20, 0x40, 0x20000000
			return s.Characteristics&initialised != 0 && s.Characteristics&(code|execute) == 0
		}
	}
	return false
}

// DataExtent reports whether the n bytes (n at least 1) at va lie inside the extent in memory of one section that holds
// data and is not code (initialised or uninitialised data, neither IMAGE_SCN_CNT_CODE nor IMAGE_SCN_MEM_EXECUTE), and how
// many of them, from the first, are file-backed. The rest lie in the section's zero-filled tail, which the loader fills
// with zeros: where a linker puts the BSS. InitialisedData is the stricter question, file-backed bytes only.
func (img *Image) DataExtent(va uint32, n int) (fileBacked int, ok bool) {
	if n < 1 {
		return 0, false
	}
	const code, initialised, uninitialised, execute = 0x20, 0x40, 0x80, 0x20000000
	for _, s := range img.Sections {
		memSize, fileSize := uint64(s.VirtualSize), uint64(s.RawSize)
		if memSize == 0 {
			memSize = fileSize
		}
		if fileSize > memSize {
			fileSize = memSize
		}
		start, end := uint64(va), uint64(va)+uint64(n)
		if start < uint64(s.VA) || end > uint64(s.VA)+memSize {
			continue
		}
		if s.Characteristics&(initialised|uninitialised) == 0 || s.Characteristics&(code|execute) != 0 {
			return 0, false
		}
		fileEnd := uint64(s.VA) + fileSize
		switch {
		case fileEnd <= start:
			return 0, true
		case fileEnd >= end:
			return n, true
		}
		return int(fileEnd - start), true //nolint:gosec // G115: less than n
	}
	return 0, false
}

// FileOffset returns the offset in the file of the n bytes starting at virtual address va, with the same rule as ReadAt:
// the range must lie inside the file-backed bytes of one section. n must be at least 1.
func (img *Image) FileOffset(va uint32, n int) (int, error) {
	if n < 1 {
		return 0, fmt.Errorf("pe: length %d is not positive", n)
	}
	return img.locate(va, n)
}

// locate maps a virtual address range of n bytes (n is not negative) to a file offset, or explains why it cannot.
func (img *Image) locate(va uint32, n int) (int, error) {
	for _, s := range img.Sections {
		size := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < size {
			size = s.VirtualSize
		}
		if va < s.VA || va-s.VA >= size {
			continue
		}
		off := int(va - s.VA)
		if off+n > int(size) {
			return 0, fmt.Errorf("pe: %d bytes at %#x run past the end of section %q", n, va, s.Name)
		}
		start := int(s.RawOffset) + off
		if start+n > len(img.data) {
			return 0, fmt.Errorf("pe: section %q is cut off in the file", s.Name)
		}
		return start, nil
	}
	return 0, fmt.Errorf("pe: address %#x is not inside the file data of any section", va)
}
