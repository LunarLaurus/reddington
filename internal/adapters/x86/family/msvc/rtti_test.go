package msvc

import (
	"encoding/binary"
	"reflect"
	"testing"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

const testBase = 0x400000

// data builds the bytes of a synthetic .data section, with the virtual address of every record.
type data struct {
	base uint32
	buf  []byte
}

func (d *data) here() uint32 { return d.base + uint32(len(d.buf)) } //nolint:gosec // G115: a small test buffer

func (d *data) align() {
	for len(d.buf)%4 != 0 {
		d.buf = append(d.buf, 0)
	}
}

func (d *data) words(v ...uint32) uint32 {
	d.align()
	at := d.here()
	for _, w := range v {
		d.buf = binary.LittleEndian.AppendUint32(d.buf, w)
	}
	return at
}

// descriptor writes a type descriptor for a decorated name and returns its address.
func (d *data) descriptor(name string) uint32 {
	at := d.words(0x1234, 0)
	d.buf = append(d.buf, name...)
	d.buf = append(d.buf, 0)
	return at
}

// hierarchy writes the base class array and the hierarchy descriptor of a class: the entries are
// (type descriptor, contained bases, mdisp, pdisp), the class itself first.
type entry struct {
	td        uint32
	contained uint32
	mdisp     uint32
	pdisp     int32
}

func (d *data) hierarchy(entries []entry) uint32 {
	var bcds []uint32
	for _, e := range entries {
		pdisp := uint32(e.pdisp) //nolint:gosec // G115: a test value
		bcds = append(bcds, d.words(e.td, e.contained, e.mdisp, pdisp, 0, 0, 0))
	}
	arr := d.words(bcds...)
	return d.words(0, 0, uint32(len(entries)), arr) //nolint:gosec // G115: a test count
}

// vtable writes a locator for the class and its table of slots, and returns the table's address.
func (d *data) vtable(td, chd uint32, offset uint32, slots ...uint32) uint32 {
	col := d.words(0, offset, 0, td, chd)
	return d.words(append([]uint32{col}, slots...)...) + 4
}

func image(t *testing.T, d *data) *pe.Image {
	t.Helper()
	text := make([]byte, 0x80)
	img, err := pe.Parse(x86fixture.PEWithExports(testBase, text, d.buf, nil))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestRTTIGivesClassesBasesAndTables(t *testing.T) {
	dataVA := x86fixture.DataVA(testBase, 0x80)
	d := &data{base: dataVA}
	tdBase := d.descriptor(".?AVBase@geo@@")
	tdDerived := d.descriptor(".?AVDerived@geo@@")
	chdBase := d.hierarchy([]entry{{tdBase, 0, 0, -1}})
	chdDerived := d.hierarchy([]entry{{tdDerived, 1, 0, -1}, {tdBase, 0, 0, -1}})
	vtBase := d.vtable(tdBase, chdBase, 0, 0x401000, 0x401010)
	vtDerived := d.vtable(tdDerived, chdDerived, 0, 0x401000, 0x401020, 0x401030)
	img := image(t, d)
	got, err := ReadRTTI(img)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d classes: %+v", len(got), got)
	}
	base, derived := got[0], got[1]
	if derived.Name != "geo::Derived" || base.Name != "geo::Base" {
		t.Fatalf("names %q %q", base.Name, derived.Name)
	}
	if len(base.Bases) != 0 {
		t.Errorf("base has bases %+v", base.Bases)
	}
	if want := []Base{{Name: "geo::Base"}}; !reflect.DeepEqual(derived.Bases, want) {
		t.Errorf("derived bases %+v, want %+v", derived.Bases, want)
	}
	wantSlots := []uint32{0x401000, 0x401010}
	if len(base.VTables) != 1 || base.VTables[0].Addr != vtBase ||
		!reflect.DeepEqual(base.VTables[0].Slots, wantSlots) {
		t.Errorf("base tables %+v", base.VTables)
	}
	if len(derived.VTables) != 1 || derived.VTables[0].Addr != vtDerived || len(derived.VTables[0].Slots) != 3 {
		t.Errorf("derived tables %+v", derived.VTables)
	}
}

func TestMultipleInheritanceGivesTwoBasesAndTwoTables(t *testing.T) {
	dataVA := x86fixture.DataVA(testBase, 0x80)
	d := &data{base: dataVA}
	tdA := d.descriptor(".?AVA@@")
	tdB := d.descriptor(".?AUB@ns@@")
	tdM := d.descriptor(".?AVMulti@@")
	chdM := d.hierarchy([]entry{{tdM, 2, 0, -1}, {tdA, 0, 0, -1}, {tdB, 0, 8, -1}})
	d.vtable(tdM, chdM, 0, 0x401000)
	vt2 := d.vtable(tdM, chdM, 8, 0x401010)
	img := image(t, d)
	got, err := ReadRTTI(img)
	if err != nil {
		t.Fatal(err)
	}
	var m *RTTIClass
	for i := range got {
		if got[i].Name == "Multi" {
			m = &got[i]
		}
	}
	if m == nil {
		t.Fatalf("no Multi in %+v", got)
	}
	if want := []Base{{Name: "A"}, {Name: "ns::B", Offset: 8}}; !reflect.DeepEqual(m.Bases, want) {
		t.Errorf("bases %+v, want %+v", m.Bases, want)
	}
	if len(m.VTables) != 2 || m.VTables[1].Offset != 8 || m.VTables[1].Addr != vt2 {
		t.Errorf("tables %+v", m.VTables)
	}
}

func TestADeepBaseIsNotADirectBase(t *testing.T) {
	dataVA := x86fixture.DataVA(testBase, 0x80)
	d := &data{base: dataVA}
	tdA, tdB, tdC := d.descriptor(".?AVA@@"), d.descriptor(".?AVB@@"), d.descriptor(".?AVC@@")
	chd := d.hierarchy([]entry{{tdC, 2, 0, -1}, {tdB, 1, 0, -1}, {tdA, 0, 0, -1}})
	d.vtable(tdC, chd, 0, 0x401000)
	got, err := ReadRTTI(image(t, d))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if c.Name == "C" && !reflect.DeepEqual(c.Bases, []Base{{Name: "B"}}) {
			t.Errorf("C's direct bases %+v, want only B (A is B's base)", c.Bases)
		}
	}
}

func TestAVirtualBaseIsMarked(t *testing.T) {
	dataVA := x86fixture.DataVA(testBase, 0x80)
	d := &data{base: dataVA}
	tdV, tdD := d.descriptor(".?AVV@@"), d.descriptor(".?AVD@@")
	chd := d.hierarchy([]entry{{tdD, 1, 0, -1}, {tdV, 0, 0, 4}})
	d.vtable(tdD, chd, 0, 0x401000)
	got, err := ReadRTTI(image(t, d))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if c.Name == "D" && (len(c.Bases) != 1 || !c.Bases[0].Virtual) {
			t.Errorf("D's bases %+v, want one virtual", c.Bases)
		}
	}
}

func TestAnImageWithoutRTTIHasNoClasses(t *testing.T) {
	d := &data{base: x86fixture.DataVA(testBase, 0x80)}
	d.words(1, 2, 3)
	got, err := ReadRTTI(image(t, d))
	if err != nil || len(got) != 0 {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestATableEndsAtTheFirstEntryThatIsNotCode(t *testing.T) {
	d := &data{base: x86fixture.DataVA(testBase, 0x80)}
	at := d.words(0x401000, 0x401004, 0x403000, 0x401008)
	if got := VTableSlots(image(t, d), at); !reflect.DeepEqual(got, []uint32{0x401000, 0x401004}) {
		t.Errorf("slots %#x", got)
	}
}
