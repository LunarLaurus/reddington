// Package borlandtables reads the type records (RTTI) and virtual tables that Borland C++ 4.x writes into a 32-bit program,
// and lays them out as the tables a project commits: classes.csv and vtables.csv.
//
// A type record lies in the code section: u32 size of the type, u16 mask (1 or 3 a class, 0x10 or 0x90 a pointer, 0x400 an
// array), u16 offset of the name. A class adds, at +8, the offset of the vtable pointer in the object (-1 none), at +12 its
// flags (1: the fields +16 to +31 are there, 2: the fields +32 to +47 are), the offsets of its base list (+16) and virtual
// base list (+18), its destructor (+40) and the offset of the list of members that have one (+46). A virtual table lies in
// the data section as {record, 0, 0, slot 0, slot 1, ...}; the table of a further base follows as {u32, u32, slot 0, ...}.
package borlandtables

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/pe"
)

// Memory is the program as the tables are read from it.
type Memory struct {
	// Code and Data hold the first address of the CODE and DATA sections and the address just past each.
	Code, Data [2]uint32
	// ReadAt returns n bytes of the program at va, or an error when it does not hold them all.
	ReadAt func(va uint32, n int) ([]byte, error)
	// Relocs are the addresses of the words the loader relocates, in order.
	Relocs []uint32
}

// FromPE takes a program apart. It needs sections named CODE and DATA, as Borland's linker names them, and relocations.
func FromPE(img *pe.Image) (Memory, error) {
	m := Memory{ReadAt: img.ReadAt}
	for _, s := range img.Sections {
		switch s.Name {
		case "CODE":
			m.Code = [2]uint32{s.VA, s.VA + s.RawSize}
		case "DATA":
			m.Data = [2]uint32{s.VA, s.VA + s.VirtualSize}
		}
	}
	if m.Code[1] == 0 || m.Data[1] == 0 {
		return Memory{}, errors.New("the program has no CODE and DATA sections, so it was not linked by Borland's linker")
	}
	for at, end := uint64(img.Base)+uint64(img.RelocRVA), uint64(img.Base)+uint64(img.RelocRVA)+uint64(img.RelocSize); at+8 <= end; {
		head, err := img.ReadAt(uint32(at), 8) //nolint:gosec // G115: an address of a 32-bit program
		if err != nil {
			return Memory{}, fmt.Errorf("relocations: %w", err)
		}
		page, size := binary.LittleEndian.Uint32(head), binary.LittleEndian.Uint32(head[4:])
		if size < 8 || uint64(size) > end-at {
			break
		}
		entries, err := img.ReadAt(uint32(at+8), int(size-8)) //nolint:gosec // G115: an address of a 32-bit program
		if err != nil {
			return Memory{}, fmt.Errorf("relocations: %w", err)
		}
		for i := 0; i+2 <= len(entries); i += 2 {
			if x := binary.LittleEndian.Uint16(entries[i:]); x>>12 == 3 { // a 32-bit address
				m.Relocs = append(m.Relocs, img.Base+page+uint32(x&0xfff))
			}
		}
		at += uint64(size)
	}
	if len(m.Relocs) == 0 {
		return Memory{}, errors.New("the program has no relocations, so its records cannot be found")
	}
	slices.Sort(m.Relocs)
	return m, nil
}

// Table is one CSV file: its name and its rows, the first of them the column names.
type Table struct {
	Name string
	Rows [][]string
}

// Text is the file's content.
func (t Table) Text() []byte {
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	_ = w.WriteAll(t.Rows) // a buffer takes every write
	return out.Bytes()
}

// part is one base or member of a class: its type record and its offset in the object.
type part struct{ record, offset uint32 }

type record struct {
	end, size, target, count, destructor, flags uint32
	mask                                        uint16
	name                                        string
	vptr                                        int32
	bases, virtualBases, members                []part
}

func (r *record) isClass() bool { return r.mask&3 != 0 }

type vtable struct {
	address, class uint32
	part           int
	slots          []uint32
}

type reader struct {
	Memory
	relocated map[uint32]bool
	types     map[uint32]*record
}

func (r *reader) u32(va uint32) (uint32, bool) {
	b, err := r.ReadAt(va, 4)
	if err != nil {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

func (r *reader) word(va uint32) uint32 {
	v, _ := r.u32(va)
	return v
}

func (r *reader) half(va uint32) uint16 {
	b, err := r.ReadAt(va, 2)
	if err != nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}

func (r *reader) inCode(v uint32) bool { return v >= r.Code[0] && v < r.Code[1] }

var typeName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_:<>, *&~()\[\]\-]*$`)

const maxName = 400

// cString reads the NUL-ended text at va, of at most maxName bytes.
func (r *reader) cString(va uint32) string {
	var out []byte
	for i := range uint32(maxName) {
		b, err := r.ReadAt(va+i, 1)
		if err != nil || b[0] == 0 {
			break
		}
		out = append(out, b[0])
	}
	return string(out)
}

// readType reads the record at a, or nil when there is none.
func (r *reader) readType(a uint32) *record {
	size, ok := r.u32(a)
	mask, name := r.half(a+4), uint32(r.half(a+6))
	if !ok || !r.inCode(a) || !slices.Contains([]uint32{8, 12, 16, 32, 48}, name) ||
		!slices.Contains([]uint16{0, 1, 3, 0x10, 0x20, 0x90, 0xa0, 0x400}, mask) {
		return nil
	}
	text := r.cString(a + name)
	if !typeName.MatchString(text) || size > 0x100000 {
		return nil
	}
	length := uint32(len(text)) //nolint:gosec // G115: at most maxName
	t := &record{size: size, mask: mask, name: text, end: a + name + length + 1}
	switch {
	case mask&0x430 != 0 && !t.isClass():
		t.target = r.word(a + 8)
		if mask == 0x400 {
			t.count = r.word(a + 12)
		}
	case t.isClass():
		t.end = a + (name+length+4)/4*4
		t.vptr, t.flags = int32(r.word(a+8)), r.word(a+12) //nolint:gosec // G115: the field is signed
		if t.flags&2 != 0 {
			t.destructor = r.word(a + 40)
		}
		for _, list := range []struct {
			bit, field, step uint32
			out              *[]part
		}{{1, 16, 12, &t.bases}, {1, 18, 12, &t.virtualBases}, {2, 46, 8, &t.members}} {
			if t.flags&list.bit == 0 {
				continue
			}
			x := uint32(r.half(a + list.field))
			if x == 0 {
				continue
			}
			for x += a; r.relocated[x]; x += list.step {
				*list.out = append(*list.out, part{r.word(x), r.word(x + 4)})
			}
			t.end = max(t.end, x+4)
		}
	}
	return t
}

// Tables reads classes.csv and vtables.csv from the program.
func Tables(m Memory) []Table {
	r := &reader{Memory: m, relocated: map[uint32]bool{}, types: map[uint32]*record{}}
	for _, at := range m.Relocs {
		r.relocated[at] = true
	}
	// Every record that a relocated pointer leads to.
	for _, at := range m.Relocs {
		v, ok := r.u32(at)
		if !ok || !r.inCode(v) || r.types[v] != nil {
			continue
		}
		if t := r.readType(v); t != nil {
			r.types[v] = t
		}
	}
	vtables := r.vtables()
	owners := r.definers(vtables)
	name := func(a uint32) string {
		if t := r.types[a]; t != nil {
			return t.name
		}
		return hexAddress(a)
	}
	list := func(parts []part) string {
		texts := make([]string, len(parts))
		for i, p := range parts {
			texts[i] = fmt.Sprintf("%s@%d", name(p.record), p.offset)
		}
		return strings.Join(texts, ";")
	}
	of := map[uint32][]string{}
	for _, v := range vtables {
		of[v.class] = append(of[v.class], fmt.Sprintf("0x%08x(%d)", v.address, len(v.slots)))
	}
	classes := [][]string{{"record", "end", "name", "kind", "size", "bases", "virtual_bases", "vtables", "vptr_offset",
		"has_destructor", "destructor", "members_with_destructor", "points_to", "mask", "flags"}}
	destructors := map[uint32]bool{}
	for _, a := range slices.Sorted(maps.Keys(r.types)) {
		t := r.types[a]
		kind := "simple"
		switch {
		case t.isClass():
			kind = "class"
		case t.count != 0:
			kind = "array"
		case t.mask&0x10 != 0:
			kind = "pointer"
		case t.target != 0:
			kind = "reference"
		}
		vptr, has, destructor, target := "", "", "", ""
		if t.isClass() {
			has = "no"
			if t.destructor != 0 {
				has = "yes"
			}
			if t.vptr != -1 {
				vptr = strconv.Itoa(int(t.vptr))
			}
		}
		if t.destructor != 0 {
			destructor, destructors[t.destructor] = hexAddress(t.destructor), true
		}
		if t.target != 0 {
			target = name(t.target)
		}
		classes = append(classes, []string{hexAddress(a), hexAddress(t.end), t.name, kind, strconv.FormatUint(uint64(t.size), 10),
			list(t.bases), list(t.virtualBases), strings.Join(of[a], ";"), vptr, has, destructor, list(t.members), target,
			fmt.Sprintf("0x%x", t.mask), fmt.Sprintf("0x%x", t.flags)})
	}
	slots := [][]string{{"vtable", "class", "part", "slot", "function", "first_defined_in", "is_destructor"}}
	for _, v := range vtables {
		for i, f := range v.slots {
			isDestructor := ""
			if destructors[f] {
				isDestructor = "yes"
			}
			slots = append(slots, []string{hexAddress(v.address), name(v.class), strconv.Itoa(v.part), strconv.Itoa(i),
				hexAddress(f), name(owners[slotKey{v.address, i}]), isDestructor})
		}
	}
	return []Table{{"classes.csv", classes}, {"vtables.csv", slots}}
}

func hexAddress(a uint32) string { return fmt.Sprintf("0x%08x", a) }

func (r *reader) vtables() []vtable {
	used := map[uint32]bool{}
	for _, at := range r.Relocs {
		if v, ok := r.u32(at); ok {
			used[v] = true
		}
	}
	slots := func(x uint32) (got []uint32, next uint32) {
		for r.relocated[x] {
			f, ok := r.u32(x)
			if !ok || !r.inCode(f) || r.types[f] != nil || (len(got) > 0 && used[x]) {
				break
			}
			got = append(got, f)
			x += 4
		}
		return got, x
	}
	var out []vtable
	for _, at := range r.Relocs {
		class, _ := r.u32(at)
		second, ok2 := r.u32(at + 4)
		third, ok3 := r.u32(at + 8)
		if at < r.Data[0] || at >= r.Data[1] || r.types[class] == nil || !ok2 || !ok3 || second != 0 || third != 0 ||
			!used[at+12] {
			continue
		}
		got, x := slots(at + 12)
		if len(got) == 0 {
			continue
		}
		out = append(out, vtable{address: at + 12, class: class, slots: got})
		for n := 1; used[x+8] && !r.relocated[x] && !r.relocated[x+4]; n++ {
			if shift := r.word(x); shift == 0 || shift >= 0x10000 {
				break
			}
			got, y := slots(x + 8)
			if len(got) == 0 {
				break
			}
			out = append(out, vtable{address: x + 8, class: class, part: n, slots: got})
			x = y
		}
	}
	return out
}

type slotKey struct {
	vtable uint32
	slot   int
}

// definers is, for each slot, the record of the first class that defines the function there, going up the first base.
func (r *reader) definers(vtables []vtable) map[slotKey]uint32 {
	first := map[uint32]vtable{}
	for _, v := range vtables {
		if v.part == 0 {
			first[v.class] = v
		}
	}
	out := map[slotKey]uint32{}
	for _, v := range vtables {
		for i, f := range v.slots {
			c, best := v.class, v.class
			// The bound keeps records that name each other as bases from going round for ever.
			for steps := 0; v.part == 0 && steps <= len(r.types); steps++ {
				t := r.types[c]
				parents := append(slices.Clone(t.bases), t.virtualBases...)
				if len(parents) == 0 || r.types[parents[0].record] == nil {
					break
				}
				c = parents[0].record
				if base, ok := first[c]; ok {
					if i >= len(base.slots) || base.slots[i] != f {
						break
					}
					best = c
				}
			}
			out[slotKey{v.address, i}] = best
		}
	}
	return out
}
