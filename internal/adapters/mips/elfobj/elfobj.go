// Package elfobj reads the ELF32 MIPS relocatable objects that the pinned compilers write (ee-gcc, little-endian; IDO,
// big-endian): the code of each function and the relocations that apply to it.
package elfobj

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The relocation types the gate understands.
const (
	R32      = uint32(elf.R_MIPS_32)
	R26      = uint32(elf.R_MIPS_26)
	HI16     = uint32(elf.R_MIPS_HI16)
	LO16     = uint32(elf.R_MIPS_LO16)
	GPRel16  = uint32(elf.R_MIPS_GPREL16)
	Literal  = uint32(elf.R_MIPS_LITERAL)
	maxBytes = 16 << 20
)

// Symbol is what a relocation points at.
type Symbol struct {
	// Name is the symbol's name; empty for a section symbol.
	Name string
	// Section is the name of the object's section that defines the symbol, empty when the object does not define it.
	Section string
	// Value is the symbol's offset inside Section.
	Value uint32
}

// Reloc is one relocation of the code section.
type Reloc struct {
	// Offset is the byte offset of the relocated word in the section (in a Function: in the function).
	Offset uint32
	Type   uint32
	Symbol Symbol
	// Addend is the constant the relocation adds to its symbol, taken from the word the compiler left. For HI16 it joins
	// the low half of the paired LO16.
	Addend int64
	// Unpaired marks a HI16 that no LO16 of the same symbol follows, so its addend is not known.
	Unpaired bool
}

// Function is one function of an object with the relocations inside it.
type Function struct {
	Name string
	// Offset is where the function starts in its section.
	Offset uint32
	// Bytes is the function's code, as long as the symbol's size says.
	Bytes []byte
	// Relocs are the relocations inside the function, with offsets from its start.
	Relocs []Reloc
}

// Object is a parsed relocatable object.
type Object struct {
	// Order is the byte order of the code.
	Order binary.ByteOrder
	// Functions are the sized function symbols of the code section, in address order.
	Functions []Function
}

// Read parses an ELF32 MIPS relocatable object. Functions are the defined function symbols of ".text" with a size.
func Read(raw []byte) (*Object, error) {
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("object is %d bytes, over %d", len(raw), maxBytes)
	}
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("read object: %w", err)
	}
	if f.Class != elf.ELFCLASS32 || f.Machine != elf.EM_MIPS || f.Type != elf.ET_REL {
		return nil, fmt.Errorf("object is not a 32-bit MIPS relocatable file (%s %s %s)", f.Class, f.Machine, f.Type)
	}
	text := f.Section(".text")
	if text == nil {
		return nil, errors.New("object has no .text section")
	}
	code, err := sectionData(text)
	if err != nil {
		return nil, err
	}
	syms, err := f.Symbols()
	if err != nil {
		return nil, fmt.Errorf("read symbols: %w", err)
	}
	relocs, err := readRelocs(f, text, code, syms)
	if err != nil {
		return nil, err
	}
	out := &Object{Order: f.ByteOrder}
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || int(s.Section) >= len(f.Sections) || f.Sections[s.Section] != text || s.Size == 0 {
			continue
		}
		start, end := s.Value, s.Value+s.Size
		if end < start || end > uint64(len(code)) {
			return nil, fmt.Errorf("function %q runs past the end of .text", s.Name)
		}
		fn := Function{Name: s.Name, Offset: uint32(start), Bytes: code[start:end]} //nolint:gosec // G115: inside .text
		for _, r := range relocs {
			if uint64(r.Offset) >= start && uint64(r.Offset) < end {
				r.Offset -= uint32(start) //nolint:gosec // G115: inside .text
				fn.Relocs = append(fn.Relocs, r)
			}
		}
		out.Functions = append(out.Functions, fn)
	}
	sort.SliceStable(out.Functions, func(i, j int) bool { return out.Functions[i].Offset < out.Functions[j].Offset })
	return out, nil
}

// Find returns the function called symbol, or called name when symbol is empty, or the object's only function when
// neither matches and symbol is empty.
func (o *Object) Find(symbol, name string) (Function, error) {
	want := symbol
	if want == "" {
		want = name
	}
	var found []Function
	for _, f := range o.Functions {
		if f.Name == want {
			found = append(found, f)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		return Function{}, fmt.Errorf("function name %q is ambiguous in the object", want)
	case symbol == "" && len(o.Functions) == 1:
		return o.Functions[0], nil
	}
	names := make([]string, 0, len(o.Functions))
	for _, f := range o.Functions {
		names = append(names, f.Name)
	}
	return Function{}, fmt.Errorf("function %q not found in the object (it defines: %s)", want, strings.Join(names, ", "))
}

func sectionData(s *elf.Section) ([]byte, error) {
	if s.Size > maxBytes {
		return nil, fmt.Errorf("section %s is %d bytes, over %d", s.Name, s.Size, maxBytes)
	}
	d, err := s.Data()
	if err != nil {
		return nil, fmt.Errorf("read section %s: %w", s.Name, err)
	}
	return d, nil
}

// readRelocs reads the REL records of the code section and works out each addend from the code.
func readRelocs(f *elf.File, text *elf.Section, code []byte, syms []elf.Symbol) ([]Reloc, error) {
	var out []Reloc
	var index []uint32
	for _, s := range f.Sections {
		if (s.Type != elf.SHT_REL && s.Type != elf.SHT_RELA) || int(s.Info) >= len(f.Sections) || f.Sections[s.Info] != text {
			continue
		}
		if s.Type == elf.SHT_RELA {
			return nil, errors.New("object has RELA relocations for .text, which no supported compiler writes")
		}
		d, err := sectionData(s)
		if err != nil {
			return nil, err
		}
		for i := 0; i+8 <= len(d); i += 8 {
			off := f.ByteOrder.Uint32(d[i:])
			info := f.ByteOrder.Uint32(d[i+4:])
			if uint64(off)+4 > uint64(len(code)) || off%4 != 0 {
				return nil, fmt.Errorf("relocation at %#x is outside .text or not aligned", off)
			}
			n := info >> 8
			var sym Symbol
			// debug/elf leaves out the null symbol, so symbol n is syms[n-1].
			if n > 0 {
				if int(n) > len(syms) {
					return nil, fmt.Errorf("relocation at %#x names symbol %d of %d", off, n, len(syms))
				}
				y := syms[n-1]
				sym.Value = uint32(y.Value) //nolint:gosec // G115: an ELF32 value
				if y.Section != elf.SHN_UNDEF && int(y.Section) < len(f.Sections) {
					sym.Section = f.Sections[y.Section].Name
				}
				if elf.ST_TYPE(y.Info) != elf.STT_SECTION {
					sym.Name = y.Name
				}
			}
			out = append(out, Reloc{Offset: off, Type: info & 0xff, Symbol: sym})
			index = append(index, n)
		}
	}
	for i := range out {
		r := &out[i]
		word := f.ByteOrder.Uint32(code[r.Offset:])
		switch r.Type {
		case R32:
			r.Addend = int64(int32(word)) //nolint:gosec // G115: the field is signed
		case R26:
			r.Addend = int64(word&0x03ffffff) << 2
		case LO16, GPRel16, Literal:
			r.Addend = int64(int16(word)) //nolint:gosec // G115: the low 16 bits, signed
		case HI16:
			r.Unpaired = true
			for j := i + 1; j < len(out); j++ {
				if out[j].Type == LO16 && index[j] == index[i] {
					low := f.ByteOrder.Uint32(code[out[j].Offset:])
					r.Addend = int64(int32(word<<16)) + int64(int16(low)) //nolint:gosec // G115: a HI16/LO16 pair
					r.Unpaired = false
					break
				}
			}
		}
	}
	return out, nil
}
