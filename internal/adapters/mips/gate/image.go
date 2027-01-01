package gate

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
)

// maxTarget bounds the size of a target file. The largest N64 cartridge is 64 MiB.
const maxTarget = 128 << 20

// z64Magic starts an N64 ROM in its own byte order. The byte-swapped dumps (v64, n64) start otherwise.
var z64Magic = []byte{0x80, 0x37, 0x12, 0x40}

// Image is the program a function is compared with: a linked ELF32 MIPS executable, read by address, or an N64 ROM,
// read by the offset the function list gives.
type Image struct {
	// Order is the byte order of the code.
	Order binary.ByteOrder
	rom   []byte
	parts []part
}

// part is a loaded section of an executable.
type part struct {
	addr uint32
	data []byte
}

// LoadImage reads a target file: an ELF32 MIPS executable or a big-endian (z64) N64 ROM.
func LoadImage(file string) (*Image, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	if st.Size() > maxTarget {
		return nil, fmt.Errorf("target %s is %d bytes, over %d", file, st.Size(), maxTarget)
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the target is the program the verifier was configured with
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	return ParseImage(raw)
}

// ParseImage is LoadImage for bytes already read.
func ParseImage(raw []byte) (*Image, error) {
	if bytes.HasPrefix(raw, z64Magic) {
		return &Image{Order: binary.BigEndian, rom: raw}, nil
	}
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("target is neither an ELF executable nor a z64 ROM (a byte-swapped dump must be converted): %w", err)
	}
	if f.Class != elf.ELFCLASS32 || f.Machine != elf.EM_MIPS || f.Type != elf.ET_EXEC {
		return nil, fmt.Errorf("target is not a 32-bit MIPS executable (%s %s %s)", f.Class, f.Machine, f.Type)
	}
	img := &Image{Order: f.ByteOrder}
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC == 0 || s.Type == elf.SHT_NOBITS || s.Size == 0 {
			continue
		}
		if s.Size > maxTarget || s.Addr+s.Size > 1<<32 {
			return nil, fmt.Errorf("target section %s is out of range", s.Name)
		}
		data, err := s.Data()
		if err != nil {
			return nil, fmt.Errorf("target section %s: %w", s.Name, err)
		}
		img.parts = append(img.parts, part{addr: uint32(s.Addr), data: data}) //nolint:gosec // G115: an ELF32 address
	}
	return img, nil
}

// Read returns the size bytes of fn in the target: at its address in an executable, at its offset in a ROM.
func (m *Image) Read(fn Function, size int) ([]byte, error) {
	if m.rom != nil {
		if !fn.HasOffset {
			return nil, fmt.Errorf("function %q needs an offset: a ROM is read by file offset", fn.Name)
		}
		end := uint64(fn.Offset) + uint64(size) //nolint:gosec // G115: a size is not negative
		if end > uint64(len(m.rom)) {
			return nil, fmt.Errorf("function %q: offset %#x and size %d run past the end of the ROM", fn.Name, fn.Offset, size)
		}
		return m.rom[fn.Offset:end], nil
	}
	if fn.HasOffset {
		return nil, fmt.Errorf("function %q has an offset, which is for a ROM target; this one is an executable", fn.Name)
	}
	for _, p := range m.parts {
		if fn.Address >= p.addr && uint64(fn.Address)+uint64(size) <= uint64(p.addr)+uint64(len(p.data)) { //nolint:gosec // G115
			return p.data[fn.Address-p.addr:][:size], nil
		}
	}
	return nil, fmt.Errorf("function %q: 0x%08x and %d bytes are not in any section of the target", fn.Name, fn.Address, size)
}
