package pe

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// RichEntry is one entry of the Rich header Microsoft's linker writes between the DOS stub and the PE header: a tool that
// contributed objects, and how many.
type RichEntry struct {
	// CompID is the tool's @comp.id: the product id in the high 16 bits and the build number in the low 16.
	CompID uint32
	// Count is the number of objects of that kind in the link.
	Count uint32
}

// Product returns the product id, the kind of tool (a C compiler, a C++ compiler, an import library).
func (e RichEntry) Product() uint16 { return uint16(e.CompID >> 16) }

// Build returns the tool's build number.
func (e RichEntry) Build() uint16 { return uint16(e.CompID & 0xFFFF) }

const (
	dosHeaderSize = 0x40
	danS          = 0x536E6144 // "DanS", the masked start of the header
)

// RichHeader reads the Rich header of a PE file. ok is false when the file has none, as with every linker but Microsoft's. A
// header whose start cannot be found is an error, because a linker that writes one always writes both ends.
func RichHeader(data []byte) (entries []RichEntry, ok bool, err error) {
	if len(data) < dosHeaderSize {
		return nil, false, errors.New("the file is shorter than a DOS header")
	}
	peOffset := int(binary.LittleEndian.Uint32(data[0x3C:]))
	if peOffset <= dosHeaderSize || peOffset > len(data) {
		return nil, false, errors.New("the DOS header points outside the file")
	}
	stub := data[:peOffset]
	end := bytes.LastIndex(stub, []byte("Rich"))
	if end < 0 || end%4 != 0 || end+8 > len(stub) {
		return nil, false, nil
	}
	key := binary.LittleEndian.Uint32(stub[end+4:])
	start := -1
	for off := end - 4; off >= dosHeaderSize; off -= 4 {
		if binary.LittleEndian.Uint32(stub[off:])^key == danS {
			start = off
			break
		}
	}
	if start < 0 {
		return nil, false, errors.New("the Rich header has no DanS start")
	}
	// DanS is followed by three masked zero words, then the entries.
	for off := start + 16; off+8 <= end; off += 8 {
		entries = append(entries, RichEntry{
			CompID: binary.LittleEndian.Uint32(stub[off:]) ^ key,
			Count:  binary.LittleEndian.Uint32(stub[off+4:]) ^ key,
		})
	}
	return entries, true, nil
}
