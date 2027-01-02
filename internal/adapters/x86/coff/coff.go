// Package coff reads MSVC COFF object files into an object.Object: sections with their bytes, a mask of the bytes a
// relocation covers, and the function symbols. Parse reads 32-bit x86 (machine 0x14c); ParseAMD64 reads 64-bit x86-64
// (machine 0x8664).
//
// Big-object files (/bigobj), the import records of an import library, relocation-count overflow sections and other
// machines are refused with a clear error.
package coff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"

	"reddington/internal/adapters/x86/object"
)

const (
	machineI386  = 0x14c
	machineAMD64 = 0x8664

	scnCode       = 0x00000020
	scnUninit     = 0x00000080
	scnRelocOvfl  = 0x01000000
	storageExtern = 2
	storageStatic = 3
	storageLabel  = 6
	typeFunction  = 0x20

	headerSize  = 20
	sectionSize = 40
	symbolSize  = 18
	relocSize   = 10

	maxSection = 64 << 20
)

// ErrUnsupported marks valid COFF that uses a feature this reader does not handle.
var ErrUnsupported = errors.New("unsupported COFF feature")

// ErrCorrupt marks input that is not well-formed COFF.
var ErrCorrupt = errors.New("corrupt COFF object")

// relocSpec describes how many bytes a relocation overwrites and whether the field is RIP/EIP-relative.
// Width 0 marks a relocation (such as ABSOLUTE or AMD64 PAIR) that overwrites no bytes directly.
type relocSpec struct {
	width    int
	relative bool
}

// i386Relocs lists the i386 relocation types and widths.
var i386Relocs = map[uint16]relocSpec{
	0:  {0, false}, // IMAGE_REL_I386_ABSOLUTE
	1:  {2, false}, // DIR16
	2:  {2, true},  // REL16
	6:  {4, false}, // DIR32
	7:  {4, false}, // DIR32NB
	9:  {2, false}, // SEG12
	10: {2, false}, // SECTION
	11: {4, false}, // SECREL
	12: {4, false}, // TOKEN
	13: {1, false}, // SECREL7
	20: {4, true},  // REL32
}

// amd64Relocs lists the AMD64 relocation types and widths. REL32_1 through REL32_5 overwrite a 4-byte RIP-relative
// displacement that is followed by 1 to 5 bytes of immediate operand; the immediate itself is not overwritten by the linker.
var amd64Relocs = map[uint16]relocSpec{
	0:  {0, false}, // IMAGE_REL_AMD64_ABSOLUTE
	1:  {8, false}, // ADDR64
	2:  {4, false}, // ADDR32
	3:  {4, false}, // ADDR32NB
	4:  {4, true},  // REL32
	5:  {4, true},  // REL32_1 (1-byte immediate follows disp32)
	6:  {4, true},  // REL32_2 (2-byte immediate follows disp32)
	7:  {4, true},  // REL32_3 (3-byte immediate follows disp32)
	8:  {4, true},  // REL32_4 (4-byte immediate follows disp32)
	9:  {4, true},  // REL32_5 (5-byte immediate follows disp32)
	10: {2, false}, // SECTION
	11: {4, false}, // SECREL
	12: {1, false}, // SECREL7
	13: {4, false}, // TOKEN
	14: {4, true},  // SREL32
	15: {0, false}, // PAIR
	16: {4, false}, // SSPAN32
}

// Parse reads one 32-bit x86 (i386) COFF object. It never panics on malformed input: every fault is an error wrapping
// ErrCorrupt or ErrUnsupported.
func Parse(data []byte) (*object.Object, error) {
	return parse(data, machineI386, "i386 (0x14c)", i386Relocs)
}

// ParseAMD64 reads one 64-bit AMD64 (x86-64) COFF object. It never panics on malformed input: every fault is an error
// wrapping ErrCorrupt or ErrUnsupported.
func ParseAMD64(data []byte) (*object.Object, error) {
	return parse(data, machineAMD64, "AMD64 (0x8664)", amd64Relocs)
}

func parse(data []byte, wantMachine uint16, wantName string, relocs map[uint16]relocSpec) (*object.Object, error) {
	if len(data) < headerSize {
		return nil, fmt.Errorf("%w: the file is %d bytes, shorter than the %d-byte header", ErrCorrupt, len(data), headerSize)
	}
	if len(data) >= 4 && binary.LittleEndian.Uint16(data) == 0 && binary.LittleEndian.Uint16(data[2:]) == 0xffff {
		// The same two words start an import record of an import library, whose version is 0 (a big-object file has 2).
		if len(data) >= 6 && binary.LittleEndian.Uint16(data[4:]) == 0 {
			return nil, fmt.Errorf("%w: an import record of an import library, which holds no code", ErrUnsupported)
		}
		return nil, fmt.Errorf("%w: big-object (/bigobj) files", ErrUnsupported)
	}
	if data[0] == 'M' && data[1] == 'Z' {
		return nil, fmt.Errorf("%w: this is an executable, not an object", ErrCorrupt)
	}
	le := binary.LittleEndian
	machine := le.Uint16(data[0:])
	if machine != wantMachine {
		return nil, fmt.Errorf("%w: machine %#x is not %s", ErrUnsupported, machine, wantName)
	}
	nSections16 := le.Uint16(data[2:])
	nSections := int(nSections16)
	symPtr := uint64(le.Uint32(data[8:]))
	nSyms := uint64(le.Uint32(data[12:]))
	optSize := uint64(le.Uint16(data[16:]))

	secTable := uint64(headerSize) + optSize
	if secTable+uint64(nSections16)*sectionSize > size(data) {
		return nil, fmt.Errorf("%w: the section table is cut off", ErrCorrupt)
	}
	var strtab []byte
	if nSyms > 0 {
		if symPtr+nSyms*symbolSize+4 > size(data) {
			return nil, fmt.Errorf("%w: the symbol table is cut off", ErrCorrupt)
		}
		stOff := symPtr + nSyms*symbolSize
		stLen := uint64(le.Uint32(data[stOff:]))
		if stLen < 4 || stOff+stLen > size(data) {
			return nil, fmt.Errorf("%w: the string table is cut off", ErrCorrupt)
		}
		strtab = data[stOff : stOff+stLen]
	}

	obj := &object.Object{Format: "coff"}
	for i := 0; i < nSections; i++ {
		h := data[secTable+uint64(i)*sectionSize:]
		name, err := sectionName(h[:8], strtab)
		if err != nil {
			return nil, err
		}
		rawSize32 := le.Uint32(h[16:])
		rawSize := uint64(rawSize32)
		rawPtr := uint64(le.Uint32(h[20:]))
		relPtr := uint64(le.Uint32(h[24:]))
		nReloc := uint64(le.Uint16(h[32:]))
		flags := le.Uint32(h[36:])
		if flags&scnRelocOvfl != 0 {
			return nil, fmt.Errorf("%w: section %q has more than 65535 relocations", ErrUnsupported, name)
		}
		seg := &object.Segment{Name: name, Code: flags&scnCode != 0, Length: rawSize32}
		if flags&scnUninit == 0 && rawSize > 0 {
			if rawSize > maxSection {
				return nil, fmt.Errorf("%w: section %q is %d bytes (limit %d)", ErrUnsupported, name, rawSize, maxSection)
			}
			if rawPtr+rawSize > size(data) {
				return nil, fmt.Errorf("%w: the data of section %q is cut off", ErrCorrupt, name)
			}
			seg.Data = append([]byte(nil), data[rawPtr:rawPtr+rawSize]...)
			seg.Mask = make([]bool, rawSize)
		}
		seg.Lines = sectionLines(data, uint64(le.Uint32(h[28:])), uint64(le.Uint16(h[34:])), symPtr, nSyms)
		if relPtr+nReloc*relocSize > size(data) {
			return nil, fmt.Errorf("%w: the relocations of section %q are cut off", ErrCorrupt, name)
		}
		for r := uint64(0); r < nReloc; r++ {
			rel := data[relPtr+r*relocSize:]
			at32 := le.Uint32(rel[0:])
			at := uint64(at32)
			typ := le.Uint16(rel[8:])
			spec, ok := relocs[typ]
			if !ok {
				return nil, fmt.Errorf("%w: relocation type %d in section %q", ErrUnsupported, typ, name)
			}
			w := spec.width
			if w == 0 {
				continue
			}
			if at > uint64(len(seg.Data)) || uint64(w) > uint64(len(seg.Data))-at {
				return nil, fmt.Errorf("%w: relocation at %#x in section %q lies outside its data", ErrCorrupt, at, name)
			}
			for k := 0; k < w; k++ {
				seg.Mask[at+uint64(k)] = true
			}
			fx := object.Fixup{Offset: at32, Width: w, Relative: spec.relative}
			if sym := uint64(le.Uint32(rel[4:])); sym < nSyms {
				if section, value, ok := ownLabel(data[symPtr+sym*symbolSize:], nSections); ok {
					// A label of the object's own sections: a reference into that section at the label's offset, as OMF
					// writes it, so the gate can check it by content.
					fx.TargetSegment, fx.Displacement = section, value
				} else if n, err := symName(data, symPtr, sym, strtab); err == nil {
					fx.Symbol = n
				}
			}
			seg.Fixups = append(seg.Fixups, fx)
		}
		obj.Segments = append(obj.Segments, seg)
	}
	return obj, readSymbols(obj, data, symPtr, nSyms, strtab)
}

func sectionName(raw []byte, strtab []byte) (string, error) {
	if raw[0] == '/' { // long name: decimal offset into the string table
		end := 1
		for end < 8 && raw[end] >= '0' && raw[end] <= '9' {
			end++
		}
		off, err := strconv.Atoi(string(raw[1:end]))
		if err != nil || off < 4 || off >= len(strtab) {
			return "", fmt.Errorf("%w: section name %q does not point into the string table", ErrCorrupt, raw)
		}
		return cString(strtab[off:]), nil
	}
	return cString(raw), nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func readSymbols(obj *object.Object, data []byte, symPtr, nSyms uint64, strtab []byte) error {
	le := binary.LittleEndian
	for i := uint64(0); i < nSyms; {
		s := data[symPtr+i*symbolSize:]
		aux := uint64(s[17])
		next := i + 1 + aux
		if next > nSyms {
			return fmt.Errorf("%w: symbol %d claims auxiliary records past the table", ErrCorrupt, i)
		}
		name, err := symName(data, symPtr, i, strtab)
		if err != nil {
			return err
		}
		value := le.Uint32(s[8:])
		section := int(le.Uint16(s[12:]))
		if section >= 0x8000 { // the section number is signed: 0 external, -1 absolute, -2 debug
			section -= 0x10000
		}
		typ := le.Uint16(s[14:])
		class := s[16]
		i = next
		switch {
		case section == -1 && name == "@comp.id":
			obj.CompID = value
		case section == 0:
			if class == storageExtern {
				obj.Externs = append(obj.Externs, name)
			}
		case section > 0 && section <= len(obj.Segments):
			isFunc := typ&0xf0 == typeFunction
			if class == storageExtern || (class == storageStatic && isFunc) {
				obj.Publics = append(obj.Publics, object.Public{
					Name: name, Segment: section - 1, Offset: value, Local: class == storageStatic, Untyped: !isFunc,
				})
			}
		}
	}
	return nil
}

// ownLabel reports whether the symbol record s is a label defined in one of the object's nSections sections, and gives the
// section's number (1-based) and the label's offset in it: a static symbol that is not a function (a section symbol such as
// .rdata, or a compiler label such as $L211) or a label (storage class 6). Externals and static functions keep their names.
func ownLabel(s []byte, nSections int) (int, uint32, bool) {
	section := int(binary.LittleEndian.Uint16(s[12:]))
	isFunc := binary.LittleEndian.Uint16(s[14:])&0xf0 == typeFunction
	class := s[16]
	label := class == storageStatic && !isFunc || class == storageLabel
	if section < 1 || section > nSections || section >= 0x8000 || !label {
		return 0, 0, false
	}
	return section, binary.LittleEndian.Uint32(s[8:]), true
}

// symName reads the name of symbol number i from the symbol table.
func symName(data []byte, symPtr, i uint64, strtab []byte) (string, error) {
	le := binary.LittleEndian
	s := data[symPtr+i*symbolSize:]
	if le.Uint32(s[0:]) == 0 {
		off := int(le.Uint32(s[4:]))
		if off < 4 || off >= len(strtab) {
			return "", fmt.Errorf("%w: symbol %d names string-table offset %d, outside the table", ErrCorrupt, i, off)
		}
		return cString(strtab[off:]), nil
	}
	return cString(s[:8]), nil
}

// size returns the length of b as an unsigned number.
func size(b []byte) uint64 {
	n := len(b)
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// sectionLines reads a section's line numbers. A record is an offset and a line, counted from the line the function begins on;
// one with line 0 names the function whose records follow. They only help a search, so a table that makes no sense gives none.
func sectionLines(data []byte, at, n, symPtr, nSyms uint64) []object.Line {
	const record = 6
	if n == 0 || at+n*record > size(data) {
		return nil
	}
	le := binary.LittleEndian
	aux := func(sym uint64) []byte { // the record behind symbol number sym
		if sym+1 >= nSyms {
			return nil
		}
		return data[symPtr+(sym+1)*symbolSize:][:symbolSize]
	}
	var out []object.Line
	base := 0
	for i := uint64(0); i < n; i++ {
		r := data[at+i*record:]
		v, line := le.Uint32(r), int(le.Uint16(r[4:]))
		if line != 0 {
			if base > 0 {
				out = append(out, object.Line{Offset: v, Line: base + line - 1})
			}
			continue
		}
		// the function's own auxiliary record names its .bf symbol, whose auxiliary record holds the line
		base = 0
		if f := aux(uint64(v)); f != nil {
			if bf := aux(uint64(le.Uint32(f))); bf != nil {
				base = int(le.Uint16(bf[4:]))
			}
		}
	}
	return out
}
