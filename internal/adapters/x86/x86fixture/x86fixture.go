// Package x86fixture builds tiny synthetic OMF, COFF and PE byte blobs for tests. Nothing here is copied from a real
// compiler or program: every byte is made up by the builders.
package x86fixture

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Func describes one function to place in a synthetic object.
type Func struct {
	// Name is the public symbol name.
	Name string
	// Code is the function body.
	Code []byte
	// Fixups lists offsets inside Code where a 4-byte fixup (a linker-filled value) starts.
	Fixups []int
	// Refs lists 4-byte references to named external symbols, such as calls.
	Refs []Ref
	// SelfRefs lists 4-byte absolute references to a segment of the same module (a jump table entry, a constant, a string).
	SelfRefs []SelfRef
	// Static writes the name, in COFF, as a static label (storage class 3, no function type), as Visual C++ writes its
	// $L labels; a Ref to the name from another function of the fixture then points at it, not at an external.
	Static bool
}

// SelfRef is a 4-byte absolute fixup against a segment of the module itself. The offset inside that segment is the value
// already written in the bytes, as the compiler leaves it.
type SelfRef struct {
	// Offset is where the 4 bytes start inside Code.
	Offset int
	// Segment is "_TEXT", "_DATA" or "_BSS".
	Segment string
	// Rel makes the fixup relative to the end of the field, as a call or jump to another place in the segment is.
	Rel bool
}

// Module is the part of a synthetic object that is not a function: the initialised data and the size of the BSS.
type Module struct {
	// Data is the content of the _DATA segment.
	Data []byte
	// BSS is the length of the _BSS segment.
	BSS int
	// BSSData, when not empty, is written into _BSS by a data record, as Borland C++ writes its uninitialised statics:
	// an LIDATA of zeros. Without it the object supplies no _BSS bytes.
	BSSData []byte
	// BSSNames are public symbols in _BSS, as a file's static objects are.
	BSSNames []BSSName
	// Refs lists the 4-byte fixups inside Data: a pointer to a named symbol or to a segment of the module itself, as in an
	// exception table or a table of pointers.
	Refs []DataRef
}

// BSSName is a public symbol at an offset of the module's _BSS segment.
type BSSName struct {
	Name   string
	Offset int
}

// DataRef is a 4-byte absolute fixup inside the module's _DATA bytes. When Symbol is set the target is that external symbol;
// otherwise it is the module's own segment named by Segment ("_TEXT", "_DATA" or "_BSS"), and the offset inside it is the
// value already written in the data bytes.
type DataRef struct {
	// Offset is where the 4 bytes start inside Data.
	Offset int
	// Symbol is the external symbol, or empty for a segment of the module.
	Symbol string
	// Segment names the module's own segment when Symbol is empty.
	Segment string
	// Rel makes the fixup self-relative, as a call to another place is.
	Rel bool
}

// Ref is a 4-byte fixup against an external symbol.
type Ref struct {
	// Offset is where the 4 bytes start inside Code.
	Offset int
	// Symbol is the external symbol the linker resolves.
	Symbol string
	// Rel is true for a self-relative reference (a call or jump), false for an absolute address.
	Rel bool
}

// refs returns every reference of f: the plain Fixups (absolute, against "_ext") and the named Refs.
func (f Func) refs() []Ref {
	var out []Ref
	for _, off := range f.Fixups {
		out = append(out, Ref{Offset: off, Symbol: "_ext"})
	}
	return append(out, f.Refs...)
}

// externs lists the distinct external symbols the functions refer to, in first-use order.
func externs(funcs []Func, mod *Module) []string {
	var out []string
	seen := map[string]bool{}
	if mod != nil {
		for _, r := range mod.Refs {
			if r.Symbol != "" && !seen[r.Symbol] {
				seen[r.Symbol] = true
				out = append(out, r.Symbol)
			}
		}
	}
	for _, f := range funcs {
		for _, r := range f.refs() {
			if !seen[r.Symbol] {
				seen[r.Symbol] = true
				out = append(out, r.Symbol)
			}
		}
	}
	if len(out) == 0 {
		out = []string{"_ext"}
	}
	return out
}

func segNumber(name string) int {
	switch name {
	case "_DATA":
		return 2
	case "_BSS":
		return 3
	}
	return 1
}

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

// OMFRecord frames one OMF record with the correct checksum.
func OMFRecord(typ byte, body []byte) []byte {
	n := len(body) + 1
	out := []byte{typ, low8(n), low8(n >> 8)}
	out = append(out, body...)
	sum := int(typ) + int(low8(n)) + int(low8(n>>8))
	for _, b := range body {
		sum += int(b)
	}
	return append(out, low8(-sum))
}

// OMFName encodes a length-prefixed OMF name.
func OMFName(s string) []byte { return append([]byte{low8(len(s))}, s...) }

// OMF builds a Borland-style module: THEADR, LNAMES, a 16-bit SEGDEF for _TEXT, an EXTDEF, PUBDEF records, one LEDATA
// holding every function back to back, a 32-bit FIXUPP for each fixup, and MODEND.
func OMF(funcs []Func) []byte { return OMFModule(funcs, nil) }

// OMFModule is OMF with the module's own _DATA and _BSS segments when mod is not nil. The segments are numbered _TEXT 1,
// _DATA 2, _BSS 3, and a SelfRef names one of them.
func OMFModule(funcs []Func, mod *Module) []byte {
	var out []byte
	out = append(out, OMFRecord(0x80, OMFName("t.cpp"))...)
	var ln []byte
	names := []string{"", "_TEXT", "CODE"}
	if mod != nil {
		names = append(names, "_DATA", "DATA", "_BSS", "BSS")
	}
	for _, s := range names {
		ln = append(ln, OMFName(s)...)
	}
	out = append(out, OMFRecord(0x96, ln)...)
	var code []byte
	starts := make([]int, len(funcs))
	for i, f := range funcs {
		starts[i] = len(code)
		code = append(code, f.Code...)
	}
	// SEGDEF: attr (byte aligned, public), length, segment name 2, class name 3, overlay 1.
	sd := []byte{0x28, low8(len(code)), low8(len(code) >> 8), 2, 3, 1}
	out = append(out, OMFRecord(0x98, sd)...)
	if mod != nil {
		out = append(out, OMFRecord(0x98, []byte{0x48, low8(len(mod.Data)), low8(len(mod.Data) >> 8), 4, 5, 1})...)
		out = append(out, OMFRecord(0x98, []byte{0x48, low8(mod.BSS), low8(mod.BSS >> 8), 6, 7, 1})...)
	}
	ext := externs(funcs, mod)
	var ed []byte
	for _, name := range ext {
		ed = append(append(ed, OMFName(name)...), 0)
	}
	out = append(out, OMFRecord(0x8C, ed)...)
	for i, f := range funcs {
		pd := []byte{0, 1}
		pd = append(pd, OMFName(f.Name)...)
		pd = append(pd, low8(starts[i]), low8(starts[i]>>8), 0)
		out = append(out, OMFRecord(0x90, pd)...)
	}
	if mod != nil {
		for _, n := range mod.BSSNames {
			pd := append([]byte{0, 3}, OMFName(n.Name)...)
			out = append(out, OMFRecord(0x90, append(pd, low8(n.Offset), low8(n.Offset>>8), 0))...)
		}
	}
	if mod != nil && len(mod.BSSData) > 0 {
		out = append(out, OMFRecord(0xA0, append([]byte{3, 0, 0}, mod.BSSData...))...)
	}
	// The _DATA bytes come first so the FIXUPP below, which belongs to the record before it, is the code's.
	if mod != nil && len(mod.Data) > 0 {
		out = append(out, OMFRecord(0xA0, append([]byte{2, 0, 0}, mod.Data...))...)
		var dfx []byte
		for _, r := range mod.Refs {
			// locat: fixup, absolute (M bit), location type 9 (32-bit offset), offset inside the _DATA record.
			loc := 0x8000 | 9<<10 | r.Offset
			if !r.Rel {
				loc |= 0x4000
			}
			if r.Symbol != "" {
				dfx = append(dfx, low8(loc>>8), low8(loc), 0x50|0x04|0x02, low8(indexOf(ext, r.Symbol)+1))
			} else {
				dfx = append(dfx, low8(loc>>8), low8(loc), 0x50|0x04, low8(segNumber(r.Segment)))
			}
		}
		if len(dfx) > 0 {
			out = append(out, OMFRecord(0x9D, dfx)...)
		}
	}
	out = append(out, OMFRecord(0xA0, append([]byte{1, 0, 0}, code...))...)
	var fx []byte
	for i, f := range funcs {
		for _, r := range f.SelfRefs {
			at := starts[i] + r.Offset
			// Target method 0: a segment of this module, by its SEGDEF number; no displacement.
			loc := 0x8000 | 9<<10 | at
			if !r.Rel {
				loc |= 0x4000
			}
			fx = append(fx, low8(loc>>8), low8(loc), 0x50|0x04, low8(segNumber(r.Segment)))
		}
		for _, r := range f.refs() {
			at := starts[i] + r.Offset
			// locat: fixup, location type 9 (32-bit offset), M bit set for segment-relative and clear for self-relative.
			// Fix data: frame method 5 (target frame, no datum), target method 2 (external), no displacement; then the
			// target datum, the external's 1-based index.
			loc := 0x8000 | 9<<10 | at
			if !r.Rel {
				loc |= 0x4000
			}
			fx = append(fx, low8(loc>>8), low8(loc), 0x50|0x04|0x02, low8(indexOf(ext, r.Symbol)+1))
		}
	}
	if len(fx) > 0 {
		out = append(out, OMFRecord(0x9D, fx)...)
	}
	return append(out, OMFRecord(0x8A, []byte{0})...)
}

// COFF builds an i386 object with one .text section holding every function, one 4-byte DIR32 relocation per fixup, and
// an external symbol per function.
func COFF(funcs []Func) []byte { return COFFStamped(funcs, 0) }

// COFFStamped is COFF with an absolute @comp.id symbol of value compID, as Microsoft's compilers write; 0 writes none.
func COFFStamped(funcs []Func, compID uint32) []byte {
	var code []byte
	starts := make([]int, len(funcs))
	for i, f := range funcs {
		starts[i] = len(code)
		code = append(code, f.Code...)
	}
	defined := map[string]int{} // the fixture's own names: a reference to one points at its symbol
	for i, f := range funcs {
		defined[f.Name] = i
	}
	var ext []string
	for _, name := range externs(funcs, nil) {
		if _, own := defined[name]; !own {
			ext = append(ext, name)
		}
	}
	var relocs [][3]int // offset, symbol index, relocation type
	for i, f := range funcs {
		for _, r := range f.refs() {
			typ := 6 // IMAGE_REL_I386_DIR32
			if r.Rel {
				typ = 20 // IMAGE_REL_I386_REL32
			}
			idx, own := defined[r.Symbol]
			if !own {
				idx = len(funcs) + indexOf(ext, r.Symbol)
			}
			relocs = append(relocs, [3]int{starts[i] + r.Offset, idx, typ})
		}
	}
	const hdr, sec = 20, 40
	rawPtr := hdr + sec
	relPtr := rawPtr + len(code)
	symPtr := relPtr + 10*len(relocs)
	var buf bytes.Buffer
	w := func(v any) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	nsyms := len(funcs) + len(ext)
	if compID != 0 {
		nsyms++
	}
	w(uint16(0x14c))
	w(uint16(1))
	w(uint32(0))
	w(low32(symPtr))
	w(low32(nsyms))
	w(uint16(0))
	w(uint16(0))
	name := [8]byte{}
	copy(name[:], ".text")
	buf.Write(name[:])
	w(uint32(0))
	w(uint32(0))
	w(low32(len(code)))
	w(uint32(rawPtr))
	w(low32(relPtr))
	w(uint32(0))
	w(low16(len(relocs)))
	w(uint16(0))
	w(uint32(0x60000020))
	buf.Write(code)
	for _, r := range relocs {
		w(low32(r[0]))
		w(low32(r[1]))
		w(low16(r[2]))
	}
	var strtab bytes.Buffer
	sym := func(nm string, value uint32, section int16, typ uint16, class byte) {
		if len(nm) <= 8 {
			n := [8]byte{}
			copy(n[:], nm)
			buf.Write(n[:])
		} else {
			w(uint32(0))
			w(low32(4 + strtab.Len()))
			strtab.WriteString(nm)
			strtab.WriteByte(0)
		}
		w(value)
		w(section)
		w(typ)
		buf.WriteByte(class)
		buf.WriteByte(0)
	}
	for i, f := range funcs {
		if f.Static {
			sym(f.Name, low32(starts[i]), 1, 0, 3)
			continue
		}
		sym(f.Name, low32(starts[i]), 1, 0x20, 2)
	}
	for _, name := range ext { // undefined externals: the relocation targets
		sym(name, 0, 0, 0, 2)
	}
	if compID != 0 { // last, so the relocations' symbol indexes stay as they are
		sym("@comp.id", compID, -1, 0, 3)
	}
	w(low32(4 + strtab.Len()))
	buf.Write(strtab.Bytes())
	return buf.Bytes()
}

// PE builds a minimal PE32 i386 image with one section named .text at RVA 0x1000 holding data, image base base.
func PE(base uint32, data []byte) []byte {
	const peOff = 0x80
	var buf bytes.Buffer
	w := func(v any) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	dos := make([]byte, peOff)
	dos[0], dos[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:], peOff)
	buf.Write(dos)
	buf.WriteString("PE\x00\x00")
	w(uint16(0x14c))
	w(uint16(1))
	w(uint32(0))
	w(uint32(0))
	w(uint32(0))
	w(uint16(96)) // optional header size, no data directories
	w(uint16(0x102))
	opt := make([]byte, 96)
	binary.LittleEndian.PutUint16(opt[0:], 0x10b)
	binary.LittleEndian.PutUint32(opt[28:], base)
	binary.LittleEndian.PutUint32(opt[56:], 0x1000+low32(len(data)))
	buf.Write(opt)
	name := [8]byte{}
	copy(name[:], ".text")
	buf.Write(name[:])
	w(low32(len(data)))
	w(uint32(0x1000))
	w(low32(len(data)))
	w(uint32(0x200))
	w(uint32(0))
	w(uint32(0))
	w(uint16(0))
	w(uint16(0))
	w(uint32(0x60000020))
	for buf.Len() < 0x200 {
		buf.WriteByte(0)
	}
	buf.Write(data)
	return buf.Bytes()
}

// low8, low16 and low32 keep the low bits of a number. The builders write small values; keeping only the low bits makes the
// narrowing exact instead of an unchecked conversion.
func low8(n int) byte { return byte(n & 0xff) }

func low16(n int) uint16 { return uint16(n & 0xffff) }

func low32(n int) uint32 { return uint32(n & 0xffffffff) }

// PEWithData is PE with a second section, .data (initialised, writable, not code), holding data. The .text section is at RVA
// 0x1000 and .data at the next 0x1000 boundary after it, so a function at base+0x1000 and a table at base+0x2000 (for text
// shorter than 0x1000) are both readable from the file.
func PEWithData(base uint32, text, data []byte) []byte { return PEWithDataTail(base, text, data, 0) }

// PEWithDataTail is PEWithData whose .data section is tail bytes longer in memory than in the file: the loader fills
// those bytes with zeros, where a linker puts the BSS.
func PEWithDataTail(base uint32, text, data []byte, tail int) []byte {
	const peOff = 0x80
	textRaw, dataRaw := 0x200, 0x200+((len(text)+0x1ff)&^0x1ff)
	dataRVA := 0x1000 + ((len(text) + 0xfff) &^ 0xfff)
	var buf bytes.Buffer
	w := func(v any) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	dos := make([]byte, peOff)
	dos[0], dos[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:], peOff)
	buf.Write(dos)
	buf.WriteString("PE\x00\x00")
	w(uint16(0x14c))
	w(uint16(2))
	w(uint32(0))
	w(uint32(0))
	w(uint32(0))
	w(uint16(96))
	w(uint16(0x102))
	opt := make([]byte, 96)
	binary.LittleEndian.PutUint16(opt[0:], 0x10b)
	binary.LittleEndian.PutUint32(opt[28:], base)
	binary.LittleEndian.PutUint32(opt[56:], low32(dataRVA+len(data)+tail))
	buf.Write(opt)
	section := func(name string, virtualSize, rva, rawSize, rawPtr int, flags uint32) {
		field := [8]byte{}
		copy(field[:], name)
		buf.Write(field[:])
		w(low32(virtualSize))
		w(low32(rva))
		w(low32(rawSize))
		w(low32(rawPtr))
		w(uint32(0))
		w(uint32(0))
		w(uint16(0))
		w(uint16(0))
		w(flags)
	}
	section(".text", len(text), 0x1000, len(text), textRaw, 0x60000020)
	section(".data", len(data)+tail, dataRVA, len(data), dataRaw, 0xC0000040)
	for buf.Len() < textRaw {
		buf.WriteByte(0)
	}
	buf.Write(text)
	for buf.Len() < dataRaw {
		buf.WriteByte(0)
	}
	buf.Write(data)
	return buf.Bytes()
}

// ProgramText is the code section of a synthetic program: its bytes, written once the import table slots are known.
type ProgramText func(slots []uint32) []byte

// PEProgram builds a synthetic program with a code section, an entry point and an import table. The code section is at
// RVA 0x1000 and is textSize bytes long; entry is the entry point's offset inside it. The imports, all from dll, get one
// 4-byte slot each in an .idata section at RVA 0x10000; text receives the virtual addresses of the slots in order so that
// it can jump through them, and must return exactly textSize bytes. Section alignment is 0x1000.
func PEProgram(base uint32, textSize int, entry uint32, dll string, names []string, text ProgramText) []byte {
	return PEProgramData(base, textSize, entry, dll, names, text, nil)
}

// PEProgramData is PEProgram with a third section, .data at RVA 0x20000 (initialised, writable, not code), holding data;
// with no data there is no third section.
func PEProgramData(base uint32, textSize int, entry uint32, dll string, names []string, text ProgramText,
	data []byte) []byte {
	const peOff, idataRVA, dataRVA = 0x80, 0x10000, 0x20000
	le := binary.LittleEndian
	// .idata: one import descriptor and a null one, the lookup table, the address table, the hint/name entries, the dll name.
	descSize := 40
	lookup := descSize
	iat := lookup + 4*(len(names)+1)
	hints := iat + 4*(len(names)+1)
	idata := make([]byte, hints)
	slots := make([]uint32, len(names))
	for i, n := range names {
		at := len(idata)
		idata = append(idata, 0, 0)
		idata = append(idata, n...)
		idata = append(idata, 0)
		if len(idata)%2 == 1 {
			idata = append(idata, 0)
		}
		le.PutUint32(idata[lookup+4*i:], low32(idataRVA+at))
		le.PutUint32(idata[iat+4*i:], low32(idataRVA+at))
		slots[i] = base + low32(idataRVA+iat+4*i)
	}
	dllAt := len(idata)
	idata = append(idata, dll...)
	idata = append(idata, 0)
	le.PutUint32(idata[0:], low32(idataRVA+lookup))
	le.PutUint32(idata[12:], low32(idataRVA+dllAt))
	le.PutUint32(idata[16:], low32(idataRVA+iat))

	code := text(slots)
	if len(code) != textSize {
		panic(fmt.Sprintf("x86fixture.PEProgram: text gave %d bytes, want %d", len(code), textSize))
	}
	textRaw := 0x400
	idataRaw := textRaw + ((textSize + 0x1ff) &^ 0x1ff)
	dataRaw := idataRaw + ((len(idata) + 0x1ff) &^ 0x1ff)
	sections := uint16(2)
	imageEnd := idataRVA + len(idata)
	if len(data) > 0 {
		sections, imageEnd = 3, dataRVA+len(data)
	}
	var buf bytes.Buffer
	w := func(v any) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	dos := make([]byte, peOff)
	dos[0], dos[1] = 'M', 'Z'
	le.PutUint32(dos[0x3c:], peOff)
	buf.Write(dos)
	buf.WriteString("PE\x00\x00")
	w(uint16(0x14c))
	w(sections)
	w(uint32(0))
	w(uint32(0))
	w(uint32(0))
	w(uint16(224))
	w(uint16(0x102))
	opt := make([]byte, 224)
	le.PutUint16(opt[0:], 0x10b)
	le.PutUint32(opt[16:], 0x1000+entry)
	le.PutUint32(opt[28:], base)
	le.PutUint32(opt[32:], 0x1000)
	le.PutUint32(opt[36:], 0x200)
	le.PutUint32(opt[56:], low32(imageEnd))
	le.PutUint32(opt[92:], 16)
	le.PutUint32(opt[104:], idataRVA)
	le.PutUint32(opt[108:], low32(descSize))
	buf.Write(opt)
	section := func(name string, size, rva, rawPtr int, flags uint32) {
		field := [8]byte{}
		copy(field[:], name)
		buf.Write(field[:])
		w(low32(size))
		w(low32(rva))
		w(low32((size + 0x1ff) &^ 0x1ff))
		w(low32(rawPtr))
		w(uint32(0))
		w(uint32(0))
		w(uint16(0))
		w(uint16(0))
		w(flags)
	}
	section(".text", textSize, 0x1000, textRaw, 0x60000020)
	section(".idata", len(idata), idataRVA, idataRaw, 0xC0000040)
	if len(data) > 0 {
		section(".data", len(data), dataRVA, dataRaw, 0xC0000040)
	}
	for buf.Len() < textRaw {
		buf.WriteByte(0)
	}
	buf.Write(code)
	for buf.Len() < idataRaw {
		buf.WriteByte(0)
	}
	buf.Write(idata)
	if len(data) > 0 {
		for buf.Len() < dataRaw {
			buf.WriteByte(0)
		}
		buf.Write(data)
	}
	for buf.Len()%0x200 != 0 {
		buf.WriteByte(0)
	}
	return buf.Bytes()
}
