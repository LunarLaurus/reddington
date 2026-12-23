// Package typeinfo decodes the type descriptors Borland C++ writes for a program (the communals named @$xt$...): the
// size of the type, its attribute mask, its name and the fields between, such as the descriptor a pointer type points
// to. A descriptor starts with the 4-byte size, the 2-byte mask and the 2-byte offset of the name from the start; the
// name ends in a NUL. The meaning of each mask bit and field is not decoded: the words are shown so that a source's own
// descriptor can be compared with the original's field by field.
package typeinfo

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	// maxNameOffset is the largest name offset accepted; anything past it is not a descriptor.
	maxNameOffset = 64
	// maxName is the longest name read.
	maxName = 256
)

// Reader returns n bytes at a virtual address of the program.
type Reader func(va uint32, n int) ([]byte, error)

// Descriptor is one decoded type descriptor.
type Descriptor struct {
	Address    uint32
	Size       uint32
	Mask       uint16
	NameOffset uint16
	Name       string
	// Fields are the 4-byte words between the header and the name: for a pointer type the first is the descriptor of
	// the type it points to.
	Fields []uint32
}

// Decode reads the descriptor at va. It refuses what does not look like one: a name offset outside 8..64, a name that
// is not printable text ending in a NUL within 256 bytes, or bytes the reader cannot supply.
func Decode(read Reader, va uint32) (Descriptor, error) {
	head, err := read(va, 8)
	if err != nil {
		return Descriptor{}, fmt.Errorf("typeinfo: no bytes at 0x%08x: %w", va, err)
	}
	d := Descriptor{Address: va, Size: binary.LittleEndian.Uint32(head), Mask: binary.LittleEndian.Uint16(head[4:]),
		NameOffset: binary.LittleEndian.Uint16(head[6:])}
	if d.NameOffset < 8 || d.NameOffset > maxNameOffset {
		return Descriptor{}, fmt.Errorf("typeinfo: 0x%08x is not a type descriptor: name offset %d", va, d.NameOffset)
	}
	body, err := read(va, int(d.NameOffset))
	if err != nil {
		return Descriptor{}, fmt.Errorf("typeinfo: no bytes at 0x%08x: %w", va, err)
	}
	for at := 8; at+4 <= int(d.NameOffset); at += 4 {
		d.Fields = append(d.Fields, binary.LittleEndian.Uint32(body[at:]))
	}
	var name strings.Builder
	for i := 0; ; i++ {
		if i == maxName {
			return Descriptor{}, fmt.Errorf("typeinfo: 0x%08x: the name runs past %d bytes", va, maxName)
		}
		c, err := read(va+uint32(d.NameOffset)+uint32(i), 1) //nolint:gosec // G115: i is below maxName
		if err != nil {
			return Descriptor{}, fmt.Errorf("typeinfo: 0x%08x: the name runs out of the image", va)
		}
		if c[0] == 0 {
			break
		}
		if c[0] < 0x20 || c[0] > 0x7e {
			return Descriptor{}, fmt.Errorf("typeinfo: 0x%08x is not a type descriptor: the name holds byte 0x%02x", va, c[0])
		}
		name.WriteByte(c[0])
	}
	if name.Len() == 0 {
		return Descriptor{}, fmt.Errorf("typeinfo: 0x%08x is not a type descriptor: the name is empty", va)
	}
	d.Name = name.String()
	return d, nil
}

// String is the descriptor as one line.
func (d Descriptor) String() string {
	fields := make([]string, len(d.Fields))
	for i, f := range d.Fields {
		fields[i] = fmt.Sprintf("0x%08x", f)
	}
	line := fmt.Sprintf("0x%08x size %d mask 0x%04x name %q", d.Address, d.Size, d.Mask, d.Name)
	if len(fields) > 0 {
		line += " fields " + strings.Join(fields, " ")
	}
	return line
}
