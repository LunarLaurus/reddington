package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	scnCode    = 0x20
	scnExecute = 0x20000000
	// maxDLLs and maxImports bound the walk of an import table, so a damaged one cannot run on forever.
	maxDLLs    = 1024
	maxImports = 1 << 16
	maxName    = 512
)

// CodeSection returns the section that holds the entry point; for an image with no entry point, the first section marked
// as code or executable.
func (img *Image) CodeSection() (Section, error) {
	if img.Entry != 0 {
		for _, s := range img.Sections {
			if img.Entry >= s.VA && img.Entry-s.VA < s.VirtualSize {
				return s, nil
			}
		}
		return Section{}, fmt.Errorf("pe: no section holds the entry point %#x", img.Entry)
	}
	for _, s := range img.Sections {
		if s.Characteristics&(scnCode|scnExecute) != 0 {
			return s, nil
		}
	}
	return Section{}, errors.New("pe: no code section")
}

// CodeRange returns the start and end of the code section in memory, its virtual size rounded up to the section alignment
// (the end is where the next section may start). Both are 0 when there is no code section.
func (img *Image) CodeRange() (start, end uint32) {
	s, err := img.CodeSection()
	if err != nil {
		return 0, 0
	}
	align := img.SectionAlignment
	if align == 0 {
		align = 1
	}
	return s.VA, s.VA + (s.VirtualSize+align-1)/align*align
}

// Imports returns the import address table: for each 4-byte slot the loader fills, "DLL!name", or "DLL!#ordinal" for an
// import by ordinal. An image with no import directory has none. A damaged table is an error, never a panic.
func (img *Image) Imports() (map[uint32]string, error) {
	out := map[uint32]string{}
	if img.ImportRVA == 0 {
		return out, nil
	}
	le := binary.LittleEndian
	for d := 0; d < maxDLLs; d++ {
		desc, err := img.ReadAt(img.Base+img.ImportRVA+uint32(20*d), 20) //nolint:gosec // G115: d is below maxDLLs
		if err != nil {
			return out, fmt.Errorf("pe: import descriptor %d: %w", d, err)
		}
		lookup, nameRVA, first := le.Uint32(desc[0:]), le.Uint32(desc[12:]), le.Uint32(desc[16:])
		if nameRVA == 0 && first == 0 {
			return out, nil
		}
		dll, err := img.cString(img.Base + nameRVA)
		if err != nil {
			return out, fmt.Errorf("pe: import descriptor %d name: %w", d, err)
		}
		table := lookup
		if table == 0 {
			table = first
		}
		for i := uint32(0); i < maxImports; i++ {
			raw, err := img.ReadAt(img.Base+table+4*i, 4)
			if err != nil {
				return out, fmt.Errorf("pe: imports of %s: %w", dll, err)
			}
			entry := le.Uint32(raw)
			if entry == 0 {
				break
			}
			slot := img.Base + first + 4*i
			if entry&0x80000000 != 0 {
				out[slot] = fmt.Sprintf("%s!#%d", dll, entry&0xFFFF)
				continue
			}
			name, err := img.cString(img.Base + entry + 2)
			if err != nil {
				return out, fmt.Errorf("pe: import %d of %s: %w", i, dll, err)
			}
			out[slot] = dll + "!" + name
		}
	}
	return out, fmt.Errorf("pe: more than %d import descriptors", maxDLLs)
}

// cString reads a zero-terminated name of at most maxName bytes.
func (img *Image) cString(va uint32) (string, error) {
	var name []byte
	for i := uint32(0); i < maxName; i++ {
		b, err := img.ReadAt(va+i, 1)
		if err != nil {
			return "", err
		}
		if b[0] == 0 {
			return string(name), nil
		}
		name = append(name, b[0])
	}
	return "", fmt.Errorf("pe: a name at %#x is longer than %d bytes", va, maxName)
}
