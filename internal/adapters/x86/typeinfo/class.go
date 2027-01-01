package typeinfo

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A class record holds, past the common 8 bytes: the offset of the virtual table pointer (all ones without one), the
// class flags, the offsets of the base list and of the virtual base list, and for a class with a destructor its address.
// The base list is 12 bytes an entry (record, offset, flags) and ends in a zero word. After the zero word that ends the
// virtual base list come the members that have a destructor, 8 bytes an entry (record, offset), ending in a zero word.
const (
	classMask       = 0x0002
	arrayMask       = 0x0400
	structMask      = 0x0001
	flagDestructor  = 0x0002
	flagConstructor = 0x0001
	vptrAt          = 8
	flagsAt         = 12
	listsAt         = 16
	deleteAt        = 20
	destructorAt    = 40
	noVptr          = 0xffffffff
	maxParts        = 64
)

// Part is a base class or a member of a class: its own record and where it lies.
type Part struct {
	Descriptor uint32
	Offset     uint32
}

// Class is a decoded class record.
type Class struct {
	Descriptor
	VptrOffset uint32
	Delete     uint32
	Destructor uint32
	// Constructor says the class declares a constructor.
	Constructor bool
	Bases       []Part
	Members     []Part
}

// VTable is one virtual table of the program: the address of its header and the class record the header names.
type VTable struct {
	Address uint32
	Record  uint32
}

func word(read Reader, va uint32) (uint32, error) {
	b, err := read(va, 4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// DecodeClass reads the class record at va.
func DecodeClass(read Reader, va uint32) (Class, error) {
	d, err := Decode(read, va)
	if err != nil {
		return Class{}, err
	}
	if d.Mask&classMask == 0 || d.NameOffset < listsAt+4 {
		return Class{}, fmt.Errorf("typeinfo: 0x%08x is not a class record", va)
	}
	c := Class{Descriptor: d}
	field := func(at uint32) uint32 {
		if at+4 > uint32(d.NameOffset) {
			return 0
		}
		return d.Fields[(at-8)/4]
	}
	c.VptrOffset = field(vptrAt)
	c.Constructor = field(flagsAt)&flagConstructor != 0
	if field(flagsAt)&flagDestructor != 0 {
		c.Delete, c.Destructor = field(deleteAt), field(destructorAt)
	}
	lists := field(listsAt)
	bases, virtuals := lists&0xffff, lists>>16
	for at := va + bases; len(c.Bases) < maxParts; at += 12 {
		record, err := word(read, at)
		if err != nil || record == 0 {
			break
		}
		offset, err := word(read, at+4)
		if err != nil {
			break
		}
		c.Bases = append(c.Bases, Part{record, offset})
	}
	if c.Destructor == 0 {
		return c, nil
	}
	at := va + virtuals
	for i := 0; i < maxParts; i++ { // past the virtual bases
		record, err := word(read, at)
		if err != nil || record == 0 {
			break
		}
		at += 12
	}
	for at += 4; len(c.Members) < maxParts; at += 8 {
		record, err := word(read, at)
		if err != nil || record == 0 {
			break
		}
		if _, err := Decode(read, record); err != nil {
			break
		}
		offset, err := word(read, at+4)
		if err != nil || offset >= c.Size {
			break
		}
		c.Members = append(c.Members, Part{record, offset})
	}
	return c, nil
}

// element splits the record name of an array member, such as Thing[7].
func element(name string) (string, int) {
	if open := strings.LastIndexByte(name, '['); open > 0 && strings.HasSuffix(name, "]") {
		if n, err := strconv.Atoi(name[open+1 : len(name)-1]); err == nil {
			return name[:open], n
		}
	}
	return name, 0
}

// template splits Name<Argument> with one plain argument.
func template(name string) (string, string, bool) {
	open := strings.IndexByte(name, '<')
	if open <= 0 || !strings.HasSuffix(name, ">") {
		return name, "", false
	}
	arg := name[open+1 : len(name)-1]
	return name[:open], arg, identifier(arg) && identifier(name[:open])
}

func identifier(s string) bool {
	for i, c := range s {
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}

// writable reports whether a declaration can name the class: a plain identifier, or a template of one with a plain
// argument.
func writable(name string) bool {
	_, ok := mangled(name)
	return ok
}

// mangled is the class name as Borland writes it inside a symbol.
func mangled(name string) (string, bool) {
	if identifier(name) {
		return name, true
	}
	if base, arg, ok := template(name); ok {
		return fmt.Sprintf("%%%s$t%d%s%%", base, len(arg), arg), true
	}
	return "", false
}

type declarer struct {
	read    Reader
	code    func(uint32) bool
	tables  map[uint32]VTable
	classes map[string]uint32
	done    map[uint32]bool
	entries map[uint32][]uint32
	header  strings.Builder
	symbols strings.Builder
	named   map[string]bool
}

// Declarations writes C++ declarations for the classes at the records given and every class they are built from, and
// the symbol map entries their records, virtual tables and functions need. code tells whether an address is in the code.
// A class is declared after its bases and members. Names of member functions and of members are placeholders.
func Declarations(read Reader, records []uint32, tables []VTable, code func(uint32) bool) (header, symbols string) {
	d := &declarer{read: read, code: code, tables: map[uint32]VTable{}, classes: map[string]uint32{},
		done: map[uint32]bool{}, entries: map[uint32][]uint32{}, named: map[string]bool{}}
	for _, t := range tables {
		d.tables[t.Record] = t
	}
	d.header.WriteString("// Written by reddington-x86gate typeinfo from the program's class records. Class names, sizes, bases and\n" +
		"// members with a destructor are the records'; the names of functions and members are placeholders.\n#pragma pack(1)\n")
	for _, r := range records {
		d.declare(r)
	}
	d.header.WriteString("#pragma pack()\n")
	return d.header.String(), d.symbols.String()
}

func (d *declarer) symbol(name string, va uint32) {
	if va == 0 || d.named[name] {
		return
	}
	d.named[name] = true
	fmt.Fprintf(&d.symbols, "[[symbol]]\nname = %q\naddress = \"0x%08x\"\n\n", name, va)
}

// virtuals are the entries of a class's virtual table: the code addresses up to the first word that is something else.
func (d *declarer) virtuals(record uint32) []uint32 {
	t, ok := d.tables[record]
	if !ok {
		return nil
	}
	var out []uint32
	for at := t.Address + 12; len(out) < 512; at += 4 {
		v, err := word(d.read, at)
		if err != nil || !d.code(v) {
			break
		}
		if _, err := Decode(d.read, v); err == nil {
			break
		}
		out = append(out, v)
	}
	return out
}

// structure writes a plain structure that a class is built from: its record gives the name and the size alone.
func (d *declarer) structure(s Descriptor) {
	if d.done[s.Address] {
		return
	}
	d.done[s.Address] = true
	fmt.Fprintf(&d.header, "// 0x%08x size 0x%02x\nstruct %s {\n    char pad00[0x%02x - 0x00];\n};\n", s.Address, s.Size, s.Name, s.Size)
}

// declare writes one class after what it is built from.
func (d *declarer) declare(record uint32) {
	if d.done[record] {
		return
	}
	d.done[record] = true
	c, err := DecodeClass(d.read, record)
	if err != nil {
		return
	}
	plain, count := element(c.Name)
	if count > 0 {
		return
	}
	m, ok := mangled(plain)
	if !ok {
		fmt.Fprintf(&d.header, "// 0x%08x: the name %q is not written\n", record, c.Name)
		return
	}
	type part struct {
		Part
		class Class
	}
	var bases, members []part
	var unwritten []string // names of bases and members that no declaration can hold
	for i, list := range [][]Part{c.Bases, c.Members} {
		for _, p := range list {
			pc, err := DecodeClass(d.read, p.Descriptor)
			if err != nil {
				// an array has a record of its own, which is no class record; it names the element
				a, aerr := Decode(d.read, p.Descriptor)
				if aerr != nil {
					continue
				}
				switch {
				case i == 0 && a.Mask == structMask && identifier(a.Name):
					d.structure(a)
				case a.Mask&arrayMask != 0 && len(a.Fields) >= 2:
					d.declare(a.Fields[0]) // the element's record; the count is the next word
				default:
					continue
				}
				pc = Class{Descriptor: a, VptrOffset: noVptr}
			} else {
				d.declare(p.Descriptor)
			}
			if of, _ := element(pc.Name); !writable(of) {
				unwritten = append(unwritten, pc.Name)
				continue
			}
			if i == 0 {
				bases = append(bases, part{p, pc})
			} else {
				members = append(members, part{p, pc})
			}
		}
	}
	d.classes[plain] = record
	entries := d.virtuals(record)
	d.entries[record] = entries
	var inherited []uint32
	var parents []string
	start, baseVptr, baseDelete := uint32(0), false, uint32(0)
	for _, b := range bases {
		parents = append(parents, "public "+b.class.Name)
		if end := b.Offset + b.class.Size; end > start {
			start = end
		}
		if b.class.VptrOffset != noVptr {
			baseVptr = true
		}
		if b.class.Delete != 0 {
			baseDelete = b.class.Delete
		}
	}
	if len(bases) > 0 {
		inherited = d.entries[bases[0].Descriptor]
	}
	d.symbol(fmt.Sprintf("@$xt$%d%s", len(m), m), record)
	if t, ok := d.tables[record]; ok {
		d.symbol("@"+m+"@3", t.Address)
	}

	for _, n := range unwritten {
		fmt.Fprintf(&d.header, "// 0x%08x: the name %q of a base or member of %s is not written\n", record, n, plain)
	}
	if tname, arg, isTemplate := template(plain); isTemplate {
		fmt.Fprintf(&d.header, "class %s;\n", arg)
		if d.named["template "+tname] {
			return
		}
		d.named["template "+tname] = true
		fmt.Fprintf(&d.header, "template <class T> class %s", tname)
	} else {
		fmt.Fprintf(&d.header, "// 0x%08x size 0x%02x\nclass %s", record, c.Size, plain)
	}
	if len(parents) > 0 {
		d.header.WriteString(" : " + strings.Join(parents, ", "))
	}
	d.header.WriteString(" {\npublic:\n")

	pad := func(from, to uint32) {
		if to > from {
			fmt.Fprintf(&d.header, "    char pad%02x[0x%02x - 0x%02x];\n", from, to, from)
		}
	}
	at := start
	if c.VptrOffset != noVptr && !baseVptr && c.VptrOffset >= at {
		pad(at, c.VptrOffset)
		at = c.VptrOffset + 4
	}
	if c.Constructor {
		fmt.Fprintf(&d.header, "    %s();\n", strings.SplitN(plain, "<", 2)[0])
	}
	virtualDtor := c.Destructor != 0 && slices.Contains(entries, c.Destructor)
	for i, v := range entries {
		switch {
		case v == c.Destructor && virtualDtor:
			d.symbol("@"+m+"@$bdtr$qv", v)
			if i >= len(inherited) {
				fmt.Fprintf(&d.header, "    virtual ~%s();  // 0x%08x\n", plain, v)
			}
		case i >= len(inherited) || inherited[i] != v:
			d.symbol(fmt.Sprintf("@%s@v%d$qv", m, i), v)
			fmt.Fprintf(&d.header, "    virtual void v%d();  // 0x%08x\n", i, v)
		}
	}
	if c.Destructor != 0 {
		d.symbol("@"+m+"@$bdtr$qv", c.Destructor)
		if !virtualDtor || slices.Index(entries, c.Destructor) < len(inherited) {
			prefix := ""
			if virtualDtor {
				prefix = "virtual "
			}
			fmt.Fprintf(&d.header, "    %s~%s();  // 0x%08x\n", prefix, strings.SplitN(plain, "<", 2)[0], c.Destructor)
		}
	}
	if c.Delete != 0 && c.Delete != baseDelete {
		d.symbol("@"+m+"@$bdele$qpv", c.Delete)
		d.header.WriteString("    void operator delete(void* p) { ::operator delete(p); }\n")
	}
	slices.SortFunc(members, func(a, b part) int { return int(a.Offset) - int(b.Offset) })
	for _, p := range members {
		if p.Offset < at {
			continue
		}
		name, n := element(p.class.Name)
		size := p.class.Size
		pad(at, p.Offset)
		if n > 0 {
			fmt.Fprintf(&d.header, "    %s m%02x[%d];\n", name, p.Offset, n)
		} else {
			fmt.Fprintf(&d.header, "    %s m%02x;\n", name, p.Offset)
		}
		at = p.Offset + size
	}
	pad(at, c.Size)
	d.header.WriteString("};\n")
}
