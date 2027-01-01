// Package mipsfixture builds synthetic ELF32 MIPS files and a compiler stub for the tests of the MIPS gate. Nothing in
// it comes from a real program.
package mipsfixture

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Sym is one symbol of a synthetic object.
type Sym struct {
	Name string
	// Text places the symbol in .text at Value; false leaves it undefined.
	Text  bool
	Func  bool
	Value uint32
	Size  uint32
}

// Rel is one relocation of .text. Sym indexes the object's symbols.
type Rel struct {
	Offset uint32
	Type   elf.R_MIPS
	Sym    int
}

// Words writes instruction words in the byte order.
func Words(order binary.ByteOrder, words ...uint32) []byte {
	out := make([]byte, 4*len(words))
	for i, w := range words {
		order.PutUint32(out[4*i:], w)
	}
	return out
}

type section struct {
	name           string
	typ            elf.SectionType
	flags          elf.SectionFlag
	addr           uint32
	data           []byte
	link, info, es uint32
}

func strtab(names []string) ([]byte, []uint32) {
	data := []byte{0}
	offsets := make([]uint32, len(names))
	for i, n := range names {
		offsets[i] = uint32(len(data)) //nolint:gosec // G115: a small test file
		data = append(append(data, n...), 0)
	}
	return data, offsets
}

// file writes an ELF32 file with the sections given, adding the null section and the section names.
func file(order binary.ByteOrder, typ elf.Type, sections []section) []byte {
	names := make([]string, 0, len(sections)+1)
	for _, s := range sections {
		names = append(names, s.name)
	}
	names = append(names, ".shstrtab")
	shstr, nameAt := strtab(names)
	sections = append(sections, section{name: ".shstrtab", typ: elf.SHT_STRTAB, data: shstr})

	const headerSize, entrySize = 52, 40
	var body bytes.Buffer
	offsets := make([]uint32, len(sections))
	for i, s := range sections {
		for (headerSize+body.Len())%4 != 0 {
			body.WriteByte(0)
		}
		offsets[i] = uint32(headerSize + body.Len()) //nolint:gosec // G115: a small test file
		body.Write(s.data)
	}
	for (headerSize+body.Len())%4 != 0 {
		body.WriteByte(0)
	}
	header := make([]byte, headerSize)
	copy(header, "\x7fELF")
	header[4] = byte(elf.ELFCLASS32)
	header[5] = byte(elf.ELFDATA2LSB)
	if order == binary.BigEndian {
		header[5] = byte(elf.ELFDATA2MSB)
	}
	header[6] = 1
	order.PutUint16(header[16:], uint16(typ))
	order.PutUint16(header[18:], uint16(elf.EM_MIPS))
	order.PutUint32(header[20:], 1)
	order.PutUint32(header[32:], uint32(headerSize+body.Len())) //nolint:gosec // G115: a small test file
	order.PutUint16(header[40:], headerSize)
	order.PutUint16(header[46:], entrySize)
	order.PutUint16(header[48:], uint16(len(sections)+1)) //nolint:gosec // G115: a few sections
	order.PutUint16(header[50:], uint16(len(sections)))   //nolint:gosec // G115: a few sections
	out := header
	out = append(out, body.Bytes()...)
	out = append(out, make([]byte, entrySize)...)
	for i, s := range sections {
		e := make([]byte, entrySize)
		for j, v := range []uint32{nameAt[i], uint32(s.typ), uint32(s.flags), s.addr, offsets[i], uint32(len(s.data)), s.link, s.info, 4, s.es} { //nolint:gosec // G115
			order.PutUint32(e[4*j:], v)
		}
		out = append(out, e...)
	}
	return out
}

// Object writes a relocatable object with code as its .text.
func Object(order binary.ByteOrder, code []byte, syms []Sym, rels []Rel) []byte {
	names := make([]string, len(syms))
	for i, s := range syms {
		names[i] = s.Name
	}
	str, nameAt := strtab(names)
	symtab := make([]byte, 16*(len(syms)+1))
	for i, s := range syms {
		e := symtab[16*(i+1):]
		order.PutUint32(e, nameAt[i])
		order.PutUint32(e[4:], s.Value)
		order.PutUint32(e[8:], s.Size)
		typ := elf.STT_OBJECT
		if s.Func {
			typ = elf.STT_FUNC
		}
		e[12] = elf.ST_INFO(elf.STB_GLOBAL, typ)
		if s.Text {
			order.PutUint16(e[14:], 1) // .text is section 1
		}
	}
	rel := make([]byte, 8*len(rels))
	for i, r := range rels {
		order.PutUint32(rel[8*i:], r.Offset)
		order.PutUint32(rel[8*i+4:], uint32(r.Sym+1)<<8|uint32(r.Type)) //nolint:gosec // G115: a few symbols
	}
	return file(order, elf.ET_REL, []section{
		{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, data: code},
		{name: ".rel.text", typ: elf.SHT_REL, data: rel, link: 3, info: 1, es: 8},
		{name: ".symtab", typ: elf.SHT_SYMTAB, data: symtab, link: 4, info: 1, es: 16},
		{name: ".strtab", typ: elf.SHT_STRTAB, data: str},
	})
}

// Program writes an executable with one loaded section of code at addr.
func Program(order binary.ByteOrder, addr uint32, code []byte) []byte {
	return file(order, elf.ET_EXEC, []section{
		{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, addr: addr, data: code},
	})
}

// Compiler is a runner that stands in for a compiler: asked to preprocess (-E or -P) it writes Preprocessed, or the
// source as it is, and otherwise it writes Object where the command line asks for the object (-o).
type Compiler struct {
	Object []byte
	// Preprocessed is what the preprocessor "expands" the source to. Nil means the source unchanged.
	Preprocessed []byte
	// Look is called with the working directory of each run.
	Look func(dir string)
	// Calls records each command line.
	Calls [][]string
}

// RunIn implements gate.Runner.
func (c *Compiler) RunIn(_ context.Context, dir, name string, args, _ []string) ([]byte, error) {
	c.Calls = append(c.Calls, append([]string{name}, args...))
	if dir == "" {
		dir = "."
	}
	if c.Look != nil {
		c.Look(dir)
	}
	at := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	output := ""
	for i, a := range args {
		if a == "-o" && i+1 < len(args) {
			output = at(args[i+1])
		}
	}
	if slices.Contains(args, "-E") || slices.Contains(args, "-P") {
		source := args[len(args)-1]
		text := c.Preprocessed
		if text == nil {
			raw, err := os.ReadFile(at(source)) //nolint:gosec // G304: a test's own file
			if err != nil {
				return nil, err
			}
			text = raw
		}
		if slices.Contains(args, "-P") {
			output = at(strings.TrimSuffix(filepath.Base(source), filepath.Ext(source)) + ".i")
		}
		return nil, os.WriteFile(output, text, 0o600) //nolint:gosec // G703: a test's own path
	}
	if output == "" {
		return []byte("no -o"), os.ErrInvalid
	}
	return nil, os.WriteFile(output, c.Object, 0o600)
}
