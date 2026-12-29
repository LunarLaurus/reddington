package borlandtables

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

const (
	codeBase = 0x401000
	dataBase = 0x402000
)

// program builds a code and a data section of 0x200 bytes each and notes the words written as relocated.
type program struct {
	code, data [0x200]byte
	relocs     []uint32
}

func (p *program) at(va uint32) []byte {
	if va >= dataBase {
		return p.data[va-dataBase:]
	}
	return p.code[va-codeBase:]
}

func (p *program) word(va, v uint32)    { binary.LittleEndian.PutUint32(p.at(va), v) }
func (p *program) pointer(va, v uint32) { p.word(va, v); p.relocs = append(p.relocs, va) }
func (p *program) half(va uint32, v uint16) {
	binary.LittleEndian.PutUint16(p.at(va), v)
}

// class writes a class record with one base when base is not 0.
func (p *program) class(va uint32, name string, base uint32) {
	p.word(va, 4)
	p.half(va+4, 3)
	p.half(va+6, 48)
	p.word(va+12, 1) // the base lists are there
	copy(p.at(va+48), name)
	if base != 0 {
		p.half(va+16, 64)
		p.pointer(va+64, base)
	}
}

func (p *program) memory() Memory {
	slices.Sort(p.relocs)
	return Memory{Code: [2]uint32{codeBase, codeBase + 0x200}, Data: [2]uint32{dataBase, dataBase + 0x200}, Relocs: p.relocs,
		ReadAt: func(va uint32, n int) ([]byte, error) {
			for _, s := range [][]byte{p.code[:], p.data[:]} {
				base := uint32(codeBase)
				if &s[0] == &p.data[0] {
					base = dataBase
				}
				if va >= base && int(va-base)+n <= len(s) {
					return s[va-base:][:n], nil
				}
			}
			return nil, errors.New("not held")
		}}
}

func TestClassesAndTheSlotsOfTheirVirtualTables(t *testing.T) {
	const base, derived, inherited, own = 0x401000, 0x401080, 0x401100, 0x401110
	p := &program{}
	p.class(base, "cBase", 0)
	p.class(derived, "cDerived", base)
	// Each table is {record, 0, 0, slots}, and code points at its first slot.
	p.pointer(dataBase, base)
	p.pointer(dataBase+12, inherited)
	p.pointer(dataBase+0x20, derived)
	p.pointer(dataBase+0x2c, inherited)
	p.pointer(dataBase+0x30, own)
	p.pointer(0x401180, dataBase+12)
	p.pointer(0x401184, dataBase+0x2c)

	got := map[string]string{}
	for _, table := range Tables(p.memory()) {
		got[table.Name] = string(table.Text())
	}
	classes := "record,end,name,kind,size,bases,virtual_bases,vtables,vptr_offset,has_destructor,destructor," +
		"members_with_destructor,points_to,mask,flags\n" +
		"0x00401000,0x00401038,cBase,class,4,,,0x0040200c(1),0,no,,,,0x3,0x1\n" +
		"0x00401080,0x004010d0,cDerived,class,4,cBase@0,,0x0040202c(2),0,no,,,,0x3,0x1\n"
	if got["classes.csv"] != classes {
		t.Errorf("classes.csv:\n%s", got["classes.csv"])
	}
	slots := "vtable,class,part,slot,function,first_defined_in,is_destructor\n" +
		"0x0040200c,cBase,0,0,0x00401100,cBase,\n" +
		"0x0040202c,cDerived,0,0,0x00401100,cBase,\n" +
		"0x0040202c,cDerived,0,1,0x00401110,cDerived,\n"
	if got["vtables.csv"] != slots {
		t.Errorf("vtables.csv:\n%s", got["vtables.csv"])
	}
}
