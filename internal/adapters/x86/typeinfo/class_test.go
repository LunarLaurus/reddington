package typeinfo

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

const testBase = 0x1000

// synthetic is synthetic memory: records and tables are written at fixed addresses.
type synthetic []byte

func (m synthetic) read(va uint32, n int) ([]byte, error) {
	at := int(va) - testBase
	if at < 0 || at+n > len(m) {
		return nil, fmt.Errorf("out of synthetic")
	}
	return m[at : at+n], nil
}

func (m synthetic) words(va uint32, w ...uint32) {
	for i, v := range w {
		binary.LittleEndian.PutUint32(m[int(va)-testBase+4*i:], v)
	}
}

// record writes a class record with a destructor: header of 48 bytes, the name, then the base and member lists.
func (m synthetic) record(va, size uint32, name string, vptr, dtor uint32, bases, members [][2]uint32) {
	nameAt := uint32(48)
	baseAt := (nameAt + uint32(len(name)) + 4) &^ 3
	virtualAt := baseAt + 12*uint32(len(bases)) + 4
	flags := uint32(0x13)
	if len(bases) > 0 {
		flags |= 4
	}
	m.words(va, size, 3|nameAt<<16, vptr, flags, baseAt|virtualAt<<16, 0, 0, 0, 1, 1, dtor, 0)
	copy(m[int(va+nameAt)-testBase:], name)
	at := va + baseAt
	for _, b := range bases {
		m.words(at, b[0], b[1], 3)
		at += 12
	}
	at = va + virtualAt + 4
	for _, f := range members {
		m.words(at, f[0], f[1])
		at += 8
	}
}

// hierarchy is a base with two virtual functions and a derived class that overrides the second, adds a destructor slot
// of its own and holds a member with a destructor.
func hierarchy() synthetic {
	m := make(synthetic, 0x1000)
	m.record(0x1100, 0x0c, "Text", 0xffffffff, 0x1010, nil, nil)
	m.record(0x1200, 0x0c, "Base", 0, 0x1020, nil, nil)
	m.record(0x1300, 0x20, "Derived", 0, 0x1030, [][2]uint32{{0x1200, 0}}, [][2]uint32{{0x1100, 0x10}})
	// vtables: the record, two zero words, the entries
	m.words(0x1500, 0x1200, 0, 0, 0x1020, 0x1040)
	m.words(0x1520, 0x1300, 0, 0, 0x1030, 0x1050, 0x1060)
	m.words(0x1540, 0x1100) // the next table's record ends the one above
	return m
}

func TestAClassRecordGivesItsBasesMembersAndDestructor(t *testing.T) {
	c, err := DecodeClass(hierarchy().read, 0x1300)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "Derived" || c.Size != 0x20 || c.Destructor != 0x1030 {
		t.Fatalf("got %+v", c)
	}
	if len(c.Bases) != 1 || c.Bases[0] != (Part{Descriptor: 0x1200}) {
		t.Fatalf("bases %+v", c.Bases)
	}
	if len(c.Members) != 1 || c.Members[0] != (Part{Descriptor: 0x1100, Offset: 0x10}) {
		t.Fatalf("members %+v", c.Members)
	}
}

func TestDeclarationsPutBasesAndMembersFirstAndKeepTheLayout(t *testing.T) {
	header, symbols := Declarations(hierarchy().read, []uint32{0x1300}, []VTable{{0x1500, 0x1200}, {0x1520, 0x1300}},
		func(va uint32) bool { return va >= 0x1000 && va < 0x1100 })
	for _, want := range []string{
		"class Base {", "class Derived : public Base {", "virtual ~Derived();", "virtual void v1();",
		"virtual void v2();", "char pad0c[0x10 - 0x0c];", "Text m10;", "char pad1c[0x20 - 0x1c];",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("header lacks %q:\n%s", want, header)
		}
	}
	if strings.Index(header, "class Text {") > strings.Index(header, "class Derived :") {
		t.Errorf("a member's class comes after its user:\n%s", header)
	}
	for _, want := range []string{
		`name = "@$xt$7Derived"` + "\n" + `address = "0x00001300"`, `name = "@Derived@3"` + "\n" + `address = "0x00001520"`,
		`name = "@Derived@v1$qv"` + "\n" + `address = "0x00001050"`, `name = "@Derived@$bdtr$qv"`,
	} {
		if !strings.Contains(symbols, want) {
			t.Errorf("symbols lack %q:\n%s", want, symbols)
		}
	}
}

// A member that is an array has an array record, not a class record. The record holds the element's record and the count,
// so the element is declared even when nothing else names its class.
func TestDeclarationsKeepAnArrayMember(t *testing.T) {
	m := hierarchy()
	m.record(0x1400, 0x0c, "Item", 0xffffffff, 0x1070, nil, nil)
	m.words(0x1600, 0x24, 0x400|16<<16, 0x1400, 3) // an array of three: size, mask and name offset, element, count
	copy(m[0x1610-testBase:], "Item[3]")
	m.record(0x1700, 0x30, "Holder", 0xffffffff, 0x1080, nil, [][2]uint32{{0x1600, 0x04}})
	header, _ := Declarations(m.read, []uint32{0x1700}, nil, func(uint32) bool { return false })
	for _, want := range []string{"class Item {", "char pad00[0x04 - 0x00];", "Item m04[3];", "char pad28[0x30 - 0x28];"} {
		if !strings.Contains(header, want) {
			t.Errorf("header lacks %q:\n%s", want, header)
		}
	}
	if strings.Index(header, "class Item {") > strings.Index(header, "class Holder") {
		t.Errorf("the element's class comes after its user:\n%s", header)
	}
}

// The record's flags say whether the class has a constructor. The compiler writes that bit into the class's record again,
// so a declaration without one gives another record.
func TestDeclarationsDeclareAConstructorTheRecordNames(t *testing.T) {
	m := hierarchy()
	header, _ := Declarations(m.read, []uint32{0x1100}, nil, func(uint32) bool { return false })
	if !strings.Contains(header, "    Text();") {
		t.Errorf("header lacks the constructor:\n%s", header)
	}
	m.words(0x110c, 0x12) // the same flags without the constructor's bit
	header, _ = Declarations(m.read, []uint32{0x1100}, nil, func(uint32) bool { return false })
	if strings.Contains(header, "    Text();") {
		t.Errorf("header gives a constructor the record does not name:\n%s", header)
	}
}

// A base that is a plain structure has a structure record, not a class record. The derived record still names it, so the
// declaration has to.
func TestDeclarationsKeepAPlainStructureBase(t *testing.T) {
	m := hierarchy()
	m.words(0x1800, 0x10, 1|16<<16, 0xffffffff, 0) // size, mask and name offset, the structure record's two words
	copy(m[0x1810-testBase:], "tagBox")
	m.record(0x1900, 0x10, "Box", 0xffffffff, 0x1090, [][2]uint32{{0x1800, 0}}, nil)
	header, _ := Declarations(m.read, []uint32{0x1900}, nil, func(uint32) bool { return false })
	for _, want := range []string{"struct tagBox {\n    char pad00[0x10 - 0x00];\n};", "class Box : public tagBox {"} {
		if !strings.Contains(header, want) {
			t.Errorf("header lacks %q:\n%s", want, header)
		}
	}
	if strings.Contains(header, "char pad00[0x10 - 0x00];\n    ~Box") {
		t.Errorf("the base is padded twice:\n%s", header)
	}
}

func TestAVirtualTableEndsAtAnyTypeDescriptor(t *testing.T) {
	m := hierarchy()
	// a pointer type's descriptor lies in the code and follows the derived class's table
	m.words(0x1080, 4, 0x10|12<<16, 0x1300)
	copy(m[0x108c-testBase:], "Derived *")
	m.words(0x1520, 0x1300, 0, 0, 0x1030, 0x1050, 0x1060, 0x1080)
	_, symbols := Declarations(m.read, []uint32{0x1300}, []VTable{{0x1500, 0x1200}, {0x1520, 0x1300}},
		func(va uint32) bool { return va >= 0x1000 && va < 0x1100 })
	if strings.Contains(symbols, "@Derived@v3$qv") {
		t.Errorf("the descriptor was read as a function:\n%s", symbols)
	}
}
