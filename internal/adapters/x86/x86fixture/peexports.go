package x86fixture

import (
	"bytes"
	"encoding/binary"
)

// ExportEntry is one export of a fixture image: a name and the virtual address it exports, or the "DLL.name" it
// forwards to when Forward is set.
type ExportEntry struct {
	Name    string
	VA      uint32
	Forward string
}

// DataVA is the virtual address of the start of the .data section of PEWithExports for a text of textLen bytes.
func DataVA(base uint32, textLen int) uint32 {
	return base + low32(0x1000+((textLen+0xfff)&^0xfff))
}

// PEWithExports builds a PE32 i386 image with a .text section at RVA 0x1000 holding text, a .data section after it
// holding data, and an export directory written after data in the .data section. The exports are listed in the order
// given; the table sorts nothing, so give them sorted by name when the reader's order matters.
func PEWithExports(base uint32, text, data []byte, exports []ExportEntry) []byte {
	const peOff, optSize = 0x80, 224
	le := binary.LittleEndian
	dataRVA := 0x1000 + ((len(text) + 0xfff) &^ 0xfff)
	dir := make([]byte, 40)
	var names bytes.Buffer
	nameAt, forwardAt := make([]int, len(exports)), make([]int, len(exports))
	for i, e := range exports {
		nameAt[i] = names.Len()
		names.WriteString(e.Name)
		names.WriteByte(0)
		if e.Forward != "" {
			forwardAt[i] = names.Len()
			names.WriteString(e.Forward)
			names.WriteByte(0)
		}
	}
	exportRVA := dataRVA + len(data)
	funcsAt := len(dir)
	namesAt := funcsAt + 4*len(exports)
	ordsAt := namesAt + 4*len(exports)
	stringsAt := ordsAt + 2*len(exports)
	le.PutUint32(dir[16:], 1)
	le.PutUint32(dir[20:], low32(len(exports)))
	le.PutUint32(dir[24:], low32(len(exports)))
	le.PutUint32(dir[28:], low32(exportRVA+funcsAt))
	le.PutUint32(dir[32:], low32(exportRVA+namesAt))
	le.PutUint32(dir[36:], low32(exportRVA+ordsAt))
	tables := make([]byte, stringsAt-len(dir))
	for i, e := range exports {
		if e.Forward != "" {
			le.PutUint32(tables[4*i:], low32(exportRVA+stringsAt+forwardAt[i]))
		} else {
			le.PutUint32(tables[4*i:], e.VA-base)
		}
		le.PutUint32(tables[4*len(exports)+4*i:], low32(exportRVA+stringsAt+nameAt[i]))
		le.PutUint16(tables[8*len(exports)+2*i:], low16(i))
	}
	section := append(append(append([]byte(nil), data...), dir...), tables...)
	section = append(section, names.Bytes()...)

	textRaw := 0x400
	dataRaw := textRaw + ((len(text) + 0x1ff) &^ 0x1ff)
	var buf bytes.Buffer
	w := func(v any) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	dos := make([]byte, peOff)
	dos[0], dos[1] = 'M', 'Z'
	le.PutUint32(dos[0x3c:], peOff)
	buf.Write(dos)
	buf.WriteString("PE\x00\x00")
	w(uint16(0x14c))
	w(uint16(2))
	w(uint32(0))
	w(uint32(0))
	w(uint32(0))
	w(uint16(optSize))
	w(uint16(0x102))
	opt := make([]byte, optSize)
	le.PutUint16(opt[0:], 0x10b)
	le.PutUint32(opt[28:], base)
	le.PutUint32(opt[32:], 0x1000)
	le.PutUint32(opt[56:], low32(dataRVA+len(section)))
	le.PutUint32(opt[92:], 16)
	le.PutUint32(opt[96:], low32(exportRVA))
	le.PutUint32(opt[100:], low32(len(dir)+len(tables)+names.Len()))
	buf.Write(opt)
	header := func(name string, size, rva, rawSize, rawPtr int, flags uint32) {
		field := [8]byte{}
		copy(field[:], name)
		buf.Write(field[:])
		w(low32(size))
		w(low32(rva))
		w(low32(rawSize))
		w(low32(rawPtr))
		w(uint32(0))
		w(uint32(0))
		w(uint16(0))
		w(uint16(0))
		w(flags)
	}
	header(".text", len(text), 0x1000, len(text), textRaw, 0x60000020)
	header(".data", len(section), dataRVA, len(section), dataRaw, 0xC0000040)
	for buf.Len() < textRaw {
		buf.WriteByte(0)
	}
	buf.Write(text)
	for buf.Len() < dataRaw {
		buf.WriteByte(0)
	}
	buf.Write(section)
	return buf.Bytes()
}
