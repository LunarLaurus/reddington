package pe

import (
	"encoding/binary"
	"fmt"
)

// Exports returns what a DLL exports: for each ordinal that has an entry, the name the DLL gives it, or "" when it is
// exported by ordinal alone. An image with no export directory has none. A damaged table is an error, never a panic.
func (img *Image) Exports() (map[uint32]string, error) {
	out := map[uint32]string{}
	if img.ExportRVA == 0 {
		return out, nil
	}
	le := binary.LittleEndian
	dir, err := img.ReadAt(img.Base+img.ExportRVA, 40)
	if err != nil {
		return nil, fmt.Errorf("pe: export directory: %w", err)
	}
	first, functions, names := le.Uint32(dir[16:]), le.Uint32(dir[20:]), le.Uint32(dir[24:])
	if functions > maxImports || names > functions {
		return nil, fmt.Errorf("pe: %d exports with %d names", functions, names)
	}
	word := func(rva uint32, size int) (uint32, error) {
		b, err := img.ReadAt(img.Base+rva, size)
		if err != nil {
			return 0, fmt.Errorf("pe: export table: %w", err)
		}
		if size == 2 {
			return uint32(le.Uint16(b)), nil
		}
		return le.Uint32(b), nil
	}
	for i := uint32(0); i < functions; i++ {
		at, err := word(le.Uint32(dir[28:])+4*i, 4)
		if err != nil {
			return nil, err
		}
		if at != 0 {
			out[first+i] = ""
		}
	}
	for i := uint32(0); i < names; i++ {
		rva, err := word(le.Uint32(dir[32:])+4*i, 4)
		if err != nil {
			return nil, err
		}
		index, err := word(le.Uint32(dir[36:])+2*i, 2)
		if err != nil {
			return nil, err
		}
		name, err := img.cString(img.Base + rva)
		if err != nil {
			return nil, fmt.Errorf("pe: export name: %w", err)
		}
		out[first+index] = name
	}
	return out, nil
}
