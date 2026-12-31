package pe

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// maxExports bounds the walk of an export table, so a damaged one cannot run on forever.
const maxExports = 1 << 20

// Export is one entry of the export address table.
type Export struct {
	// Name is the exported name, "" for an export by ordinal only.
	Name string
	// Ordinal is the ordinal, the table's base added.
	Ordinal uint32
	// VA is the virtual address of the exported code or data; 0 for a forwarder.
	VA uint32
	// Forwarder is "DLL.name" when the entry forwards to another module, else "".
	Forwarder string
}

// ExportEntries returns the export table, named exports sorted by name and ordinal-only ones after them by ordinal. An
// image with no export directory has none. A damaged table is an error, never a panic.
func (img *Image) ExportEntries() ([]Export, error) {
	if img.ExportRVA == 0 || img.ExportSize < 40 {
		return nil, nil
	}
	le := binary.LittleEndian
	dir, err := img.ReadAt(img.Base+img.ExportRVA, 40)
	if err != nil {
		return nil, fmt.Errorf("pe: export directory: %w", err)
	}
	ordBase, nFuncs, nNames := le.Uint32(dir[16:]), le.Uint32(dir[20:]), le.Uint32(dir[24:])
	funcs, names, ords := le.Uint32(dir[28:]), le.Uint32(dir[32:]), le.Uint32(dir[36:])
	if nFuncs > maxExports || nNames > maxExports {
		return nil, fmt.Errorf("pe: export table claims %d functions and %d names", nFuncs, nNames)
	}
	table, err := img.ReadAt(img.Base+funcs, int(nFuncs)*4)
	if err != nil {
		return nil, fmt.Errorf("pe: export address table: %w", err)
	}
	out := make([]Export, nFuncs)
	for i := range out {
		rva := le.Uint32(table[4*i:])
		out[i].Ordinal = ordBase + uint32(i) //nolint:gosec // G115: i is below maxExports
		switch {
		case rva == 0:
		case rva >= img.ExportRVA && rva-img.ExportRVA < img.ExportSize:
			fwd, err := img.cString(img.Base + rva)
			if err != nil {
				return nil, fmt.Errorf("pe: export %d forwarder: %w", i, err)
			}
			out[i].Forwarder = fwd
		default:
			out[i].VA = img.Base + rva
		}
	}
	nameTable, err := img.ReadAt(img.Base+names, int(nNames)*4)
	if err != nil {
		return nil, fmt.Errorf("pe: export name table: %w", err)
	}
	ordTable, err := img.ReadAt(img.Base+ords, int(nNames)*2)
	if err != nil {
		return nil, fmt.Errorf("pe: export ordinal table: %w", err)
	}
	for i := 0; i < int(nNames); i++ {
		idx := int(le.Uint16(ordTable[2*i:]))
		if idx >= len(out) {
			return nil, fmt.Errorf("pe: export name %d has index %d of %d", i, idx, len(out))
		}
		name, err := img.cString(img.Base + le.Uint32(nameTable[4*i:]))
		if err != nil {
			return nil, fmt.Errorf("pe: export name %d: %w", i, err)
		}
		out[idx].Name = name
	}
	kept := out[:0]
	for _, e := range out {
		if e.VA != 0 || e.Forwarder != "" {
			kept = append(kept, e)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool {
		a, b := kept[i], kept[j]
		if (a.Name == "") != (b.Name == "") {
			return a.Name != ""
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Ordinal < b.Ordinal
	})
	return kept, nil
}
