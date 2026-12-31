package msvc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"reddington/internal/adapters/x86/demangle"
	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/pe"
)

// VTable, Base and RTTIClass are the family-neutral records the class layout command reads.
type (
	// VTable is one virtual function table of a class.
	VTable = family.VTable
	// Base is a direct base class.
	Base = family.Base
	// RTTIClass is a class read from the Visual C++ run-time type information the compiler writes under /GR.
	RTTIClass = family.ClassRecord
)

// maxSlots bounds how many entries of a table are read; maxBases bounds a class's base array.
const (
	maxSlots = 1024
	maxBases = 256
)

// isCode reports whether va lies in a section the loader maps executable or marks as code.
func isCode(img *pe.Image, va uint32) bool {
	const code, execute = 0x20, 0x20000000
	for _, s := range img.Sections {
		size := max(s.VirtualSize, s.RawSize)
		if va >= s.VA && va-s.VA < size {
			return s.Characteristics&(code|execute) != 0
		}
	}
	return false
}

// dataSections returns the bytes of every section that holds initialised data and is not code, with its address.
func dataSections(img *pe.Image) ([]section, error) {
	const code, initialised, execute = 0x20, 0x40, 0x20000000
	var out []section
	for _, s := range img.Sections {
		if s.Characteristics&initialised == 0 || s.Characteristics&(code|execute) != 0 {
			continue
		}
		n := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < n {
			n = s.VirtualSize
		}
		b, err := img.ReadAt(s.VA, int(n))
		if err != nil {
			return nil, fmt.Errorf("msvc: read section %s: %w", s.Name, err)
		}
		out = append(out, section{va: s.VA, data: b})
	}
	return out, nil
}

type section struct {
	va   uint32
	data []byte
}

// descriptor is a type descriptor's decoded name.
type descriptor struct{ kind, name string }

// VTableSlots reads the code addresses of the virtual function table at va.
func VTableSlots(img *pe.Image, va uint32) []uint32 {
	var out []uint32
	for i := uint32(0); i < maxSlots; i++ {
		raw, err := img.ReadAt(va+4*i, 4)
		if err != nil {
			break
		}
		target := binary.LittleEndian.Uint32(raw)
		if !isCode(img, target) {
			break
		}
		out = append(out, target)
	}
	return out
}

// ReadRTTI finds the classes whose run-time type information the image holds. It looks for the decorated names
// (".?AVName@@") of type descriptors in the data sections, then for the complete object locators that point at a
// descriptor, then for the virtual function tables that point at a locator (the locator sits 4 bytes before the table).
// An image built without /GR holds none, and the result is empty.
func ReadRTTI(img *pe.Image) ([]RTTIClass, error) {
	secs, err := dataSections(img)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	descriptors := map[uint32]descriptor{}
	for _, s := range secs {
		for from := 0; ; {
			at := bytes.Index(s.data[from:], []byte(".?A"))
			if at < 0 {
				break
			}
			at += from
			from = at + 3
			end := bytes.IndexByte(s.data[at:], 0)
			if end < 0 || at < 8 {
				continue
			}
			kind, name, err := demangle.TypeName(string(s.data[at : at+end]))
			if err != nil {
				continue
			}
			if le.Uint32(s.data[at-4:]) != 0 { // the descriptor's spare word
				continue
			}
			descriptors[s.va+uint32(at)-8] = descriptor{kind, name} //nolint:gosec // G115: offset inside a section
		}
	}
	// Complete object locators: signature 0, and the descriptor at +12.
	type locator struct{ addr, td, hierarchy uint32 }
	var locators []locator
	for _, s := range secs {
		for at := 0; at+4 <= len(s.data); at += 4 {
			td := le.Uint32(s.data[at:])
			if _, ok := descriptors[td]; !ok || at < 12 || at+8 > len(s.data) {
				continue
			}
			if le.Uint32(s.data[at-12:]) != 0 {
				continue
			}
			addr := s.va + uint32(at) - 12 //nolint:gosec // G115: offset inside a section
			locators = append(locators, locator{addr, td, le.Uint32(s.data[at+4:])})
		}
	}
	byLocator := map[uint32]locator{}
	for _, l := range locators {
		byLocator[l.addr] = l
	}
	classes := map[uint32]*RTTIClass{}
	for _, l := range locators {
		d := descriptors[l.td]
		c := classes[l.td]
		if c == nil {
			bases, err := readBases(img, l.hierarchy, descriptors)
			if err != nil {
				continue // a locator whose hierarchy is not valid is not one
			}
			c = &RTTIClass{Name: d.name, Kind: d.kind, TypeDescriptor: l.td, Bases: bases}
			classes[l.td] = c
		}
	}
	for _, s := range secs {
		for at := 0; at+8 <= len(s.data); at += 4 {
			l, ok := byLocator[le.Uint32(s.data[at:])]
			if !ok {
				continue
			}
			c := classes[l.td]
			if c == nil {
				continue
			}
			addr := s.va + uint32(at) + 4 //nolint:gosec // G115: offset inside a section
			raw, err := img.ReadAt(l.addr+4, 4)
			if err != nil {
				continue
			}
			offset := int32(le.Uint32(raw)) //nolint:gosec // G115: a signed field
			c.VTables = append(c.VTables, VTable{Addr: addr, Offset: int(offset), Slots: VTableSlots(img, addr)})
		}
	}
	out := make([]RTTIClass, 0, len(classes))
	for _, c := range classes {
		sort.Slice(c.VTables, func(i, j int) bool { return c.VTables[i].Offset < c.VTables[j].Offset })
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// readBases reads a class hierarchy descriptor and returns the direct bases. The base class array lists the class
// itself first and then every base below it, depth first; an entry that holds contained bases covers the entries
// after it.
func readBases(img *pe.Image, chd uint32, descriptors map[uint32]descriptor) ([]Base, error) {
	le := binary.LittleEndian
	h, err := img.ReadAt(chd, 16)
	if err != nil {
		return nil, err
	}
	n := int(le.Uint32(h[8:]))
	if le.Uint32(h) != 0 || n < 1 || n > maxBases {
		return nil, fmt.Errorf("msvc: %#x is not a class hierarchy descriptor", chd)
	}
	arr, err := img.ReadAt(le.Uint32(h[12:]), 4*n)
	if err != nil {
		return nil, err
	}
	type entry struct {
		name      string
		contained int
		mdisp     int
		virtual   bool
	}
	entries := make([]entry, n)
	for i := range entries {
		raw, err := img.ReadAt(le.Uint32(arr[4*i:]), 28)
		if err != nil {
			return nil, err
		}
		d, ok := descriptors[le.Uint32(raw)]
		if !ok {
			return nil, fmt.Errorf("msvc: a base of %#x has no type descriptor", chd)
		}
		mdisp, pdisp := int32(le.Uint32(raw[8:])), int32(le.Uint32(raw[12:])) //nolint:gosec // G115: signed fields
		entries[i] = entry{d.name, int(le.Uint32(raw[4:])), int(mdisp), pdisp != -1}
	}
	var out []Base
	for i := 1; i < n; {
		e := entries[i]
		out = append(out, Base{Name: e.name, Offset: e.mdisp, Virtual: e.virtual})
		i += 1 + e.contained
	}
	return out, nil
}
