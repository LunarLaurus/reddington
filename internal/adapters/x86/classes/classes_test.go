package classes

import (
	"encoding/binary"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family/msvc"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

const base = 0x400000

// data builds a synthetic .data section holding run-time type records and tables.
type data struct {
	base uint32
	buf  []byte
}

func (d *data) here() uint32 { return d.base + uint32(len(d.buf)) } //nolint:gosec // G115: a small test buffer

func (d *data) words(v ...uint32) uint32 {
	for len(d.buf)%4 != 0 {
		d.buf = append(d.buf, 0)
	}
	at := d.here()
	for _, w := range v {
		d.buf = binary.LittleEndian.AppendUint32(d.buf, w)
	}
	return at
}

func (d *data) descriptor(name string) uint32 {
	at := d.words(0x1234, 0)
	d.buf = append(d.buf, name...)
	d.buf = append(d.buf, 0)
	return at
}

// hierarchy writes the base class array of (type descriptor, contained bases) pairs, the class first.
func (d *data) hierarchy(entries ...[2]uint32) uint32 {
	var bcds []uint32
	for _, e := range entries {
		bcds = append(bcds, d.words(e[0], e[1], 0, 0xffffffff, 0, 0, 0))
	}
	arr := d.words(bcds...)
	return d.words(0, 0, uint32(len(entries)), arr) //nolint:gosec // G115: a test count
}

func (d *data) vtable(td, chd uint32, slots ...uint32) uint32 {
	col := d.words(0, 0, 0, td, chd)
	return d.words(append([]uint32{col}, slots...)...) + 4
}

// text assembles code at 0x401000, each function at its own offset.
type text struct{ buf []byte }

func (t *text) at(offset int) uint32 {
	for len(t.buf) < offset {
		t.buf = append(t.buf, 0xCC)
	}
	return 0x401000 + uint32(offset) //nolint:gosec // G115: a small test offset
}

func (t *text) emit(b ...byte) { t.buf = append(t.buf, b...) }

func (t *text) imm32(v uint32) { t.buf = binary.LittleEndian.AppendUint32(t.buf, v) }

func (t *text) call(target uint32) {
	t.emit(0xE8)
	t.imm32(target - (0x401000 + uint32(len(t.buf)) + 4)) //nolint:gosec // G115: a small test buffer
}

// program is the synthetic program: Shape (vtable, 0x14 bytes) and Circle : Shape (0x18 bytes), with the constructors
// called by one function that does the two new-expressions.
type program struct {
	img     *pe.Image
	exports []x86fixture.ExportEntry
	addr    map[string]uint32
}

type shape struct {
	rtti          bool // write the run-time type records
	exportVTables bool // export ??_7 names
	exportCtors   bool
	exportNew     bool
	// exportBaseTable exports Shape's table under the name of a table kept for a base's sub-object.
	exportBaseTable bool
	// exportShapeTable exports Shape's table only.
	exportShapeTable bool
	// overrideArea gives Circle its own Area, exported as a virtual function of Circle, in Circle's table.
	overrideArea bool
	// circleSlot, when set, is the one slot of Circle's table instead.
	circleSlot uint32
	// news says which new-expressions UseAll does: 0 both, 1 only Shape's, 2 only Circle's, 3 both and a second
	// Circle of 28 bytes.
	news int
	// shapeSize is the size the new-expression of Shape pushes, 0x14 when 0.
	shapeSize byte
	// circleCtor is how Circle's constructor reaches Shape's table: "" calls Shape's constructor first, "inline" stores
	// Shape's table itself first, "after" stores its own table and then calls Shape's constructor.
	circleCtor string
}

func build(t *testing.T, s shape) *program {
	t.Helper()
	const textLen = 0x200
	d := &data{base: x86fixture.DataVA(base, textLen)}
	var vtShape, vtCircle uint32
	if s.rtti {
		tdShape, tdCircle := d.descriptor(".?AVShape@@"), d.descriptor(".?AVCircle@@")
		chdShape := d.hierarchy([2]uint32{tdShape, 0})
		chdCircle := d.hierarchy([2]uint32{tdCircle, 1}, [2]uint32{tdShape, 0})
		vtShape = d.vtable(tdShape, chdShape, 0x401050)
		vtCircle = d.vtable(tdCircle, chdCircle, 0x401050)
	} else {
		circleSlot := uint32(0x401050)
		switch {
		case s.circleSlot != 0:
			circleSlot = s.circleSlot
		case s.overrideArea:
			circleSlot = 0x401110
		}
		vtShape = d.words(0x401050)
		vtCircle = d.words(circleSlot)
	}
	tx := &text{}
	p := &program{addr: map[string]uint32{}}
	fn := func(name string, offset int, body func()) {
		p.addr[name] = tx.at(offset)
		body()
	}
	fn("GetSides", 0x000, func() { tx.emit(0x8B, 0x41, 0x04, 0xC3) })
	fn("SetSides", 0x010, func() { tx.emit(0x8B, 0x44, 0x24, 0x04, 0x89, 0x41, 0x04, 0xC2, 0x04, 0x00) })
	fn("IsBig", 0x020, func() { tx.emit(0xF6, 0x41, 0x09, 0x04, 0x0F, 0x95, 0xC0, 0xC3) })
	fn("ShapeCtor", 0x030, func() {
		tx.emit(0x8B, 0xC1, 0xC7, 0x01)
		tx.imm32(vtShape)
		tx.emit(0xC7, 0x41, 0x04, 0, 0, 0, 0, 0xC3)
	})
	fn("Area", 0x050, func() { tx.emit(0xD9, 0x41, 0x0C, 0xC3) })
	fn("GetRadius", 0x060, func() { tx.emit(0x8B, 0x41, 0x14, 0xC3) })
	fn("CircleCtor", 0x070, func() {
		tx.emit(0x56, 0x8B, 0xF1)
		switch s.circleCtor {
		case "inline":
			tx.emit(0xC7, 0x06)
			tx.imm32(vtShape)
		case "after":
			tx.emit(0xC7, 0x06)
			tx.imm32(vtCircle)
			tx.emit(0x8B, 0xCE)
			tx.call(p.addr["ShapeCtor"])
			tx.emit(0x5E, 0xC3)
			return
		default:
			tx.call(p.addr["ShapeCtor"])
		}
		tx.emit(0xC7, 0x06)
		tx.imm32(vtCircle)
		tx.emit(0x5E, 0xC3)
	})
	fn("New", 0x0A0, func() { tx.emit(0xC3) })
	fn("UseAll", 0x0B0, func() {
		if s.news != 2 {
			size := s.shapeSize
			if size == 0 {
				size = 0x14
			}
			tx.emit(0x6A, size)
			tx.call(p.addr["New"])
			tx.emit(0x83, 0xC4, 0x04, 0x8B, 0xC8)
			tx.call(p.addr["ShapeCtor"])
		}
		if s.news != 1 {
			tx.emit(0x6A, 0x18)
			tx.call(p.addr["New"])
			tx.emit(0x83, 0xC4, 0x04, 0x8B, 0xC8)
			tx.call(p.addr["CircleCtor"])
		}
		if s.news == 3 { // a second Circle of another size: two sizes for one class
			tx.emit(0x6A, 0x1C)
			tx.call(p.addr["New"])
			tx.emit(0x83, 0xC4, 0x04, 0x8B, 0xC8)
			tx.call(p.addr["CircleCtor"])
		}
		tx.emit(0xC3)
	})
	fn("GetOuter", 0x100, func() { tx.emit(0x8B, 0x41, 0x04, 0xC3) })
	fn("CircleArea", 0x110, func() { tx.emit(0xD9, 0x41, 0x10, 0xC3) })
	for len(tx.buf) < textLen {
		tx.emit(0xCC)
	}
	add := func(name, key string) {
		p.exports = append(p.exports, x86fixture.ExportEntry{Name: name, VA: p.addr[key]})
	}
	add("?GetSides@Shape@@QBEHXZ", "GetSides")
	add("?SetSides@Shape@@QAEXH@Z", "SetSides")
	add("?IsBig@Shape@@QBE_NXZ", "IsBig")
	add("?Area@Shape@@UBEMXZ", "Area")
	add("?GetRadius@Circle@@QBEHXZ", "GetRadius")
	add("?GetOuter@Circle@@QBEHXZ", "GetOuter")
	add("?UseAll@@YAXXZ", "UseAll")
	if s.overrideArea {
		add("?Area@Circle@@UBEMXZ", "CircleArea")
	}
	if s.exportCtors {
		add("??0Shape@@QAE@XZ", "ShapeCtor")
		add("??0Circle@@QAE@XZ", "CircleCtor")
	}
	if s.exportNew {
		add("??2@YAPAXI@Z", "New")
	}
	if s.exportVTables {
		p.exports = append(p.exports, x86fixture.ExportEntry{Name: "??_7Shape@@6B@", VA: vtShape},
			x86fixture.ExportEntry{Name: "??_7Circle@@6B@", VA: vtCircle})
	}
	if s.exportShapeTable {
		p.exports = append(p.exports, x86fixture.ExportEntry{Name: "??_7Shape@@6B@", VA: vtShape})
	}
	if s.exportBaseTable {
		p.exports = append(p.exports, x86fixture.ExportEntry{Name: "??_7Shape@@6BExtra@@@", VA: vtShape})
	}
	img, err := pe.Parse(x86fixture.PEWithExports(base, tx.buf, d.buf, p.exports))
	if err != nil {
		t.Fatal(err)
	}
	p.img = img
	return p
}

func find(rep *Report, name string) *Class {
	for _, c := range rep.Classes {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func field(c *Class, off uint32) (typ, name string, ok bool) {
	for _, f := range c.Layout.Fields {
		if f.Offset == off {
			return f.Type, f.Name, true
		}
	}
	return "", "", false
}

func TestClassesComeFromExportsAccessesTypeRecordsAndNewExpressions(t *testing.T) {
	p := build(t, shape{rtti: true, exportCtors: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Unparsed != 0 || rep.RTTIClasses != 2 || rep.NewSites != 2 {
		t.Errorf("unparsed %d rtti %d new sites %d", rep.Unparsed, rep.RTTIClasses, rep.NewSites)
	}
	s, c := find(rep, "Shape"), find(rep, "Circle")
	if s == nil || c == nil {
		t.Fatalf("classes %v", rep.Classes)
	}
	if s.Size != 0x14 || c.Size != 0x18 || !strings.Contains(s.SizeSource, "name") {
		t.Errorf("sizes %d %d, source %q", s.Size, c.Size, s.SizeSource)
	}
	if typ, name, ok := field(s, 4); !ok || typ != "int" || name != "Sides" {
		t.Errorf("Shape +4: %q %q %v", typ, name, ok)
	}
	// IsBig tests a bit: its bool is a bit of a byte, so the member is not typed bool.
	if typ, _, ok := field(s, 9); !ok || typ != "char" {
		t.Errorf("Shape +9: %q %v", typ, ok)
	}
	if typ, _, ok := field(s, 0xc); !ok || typ != "float" {
		t.Errorf("Shape +0xc: %q %v", typ, ok)
	}
	if len(s.Layout.Conflicts) != 0 || len(c.Layout.Conflicts) != 0 {
		t.Errorf("conflicts %+v %+v", s.Layout.Conflicts, c.Layout.Conflicts)
	}
	if len(c.Bases) != 1 || c.Bases[0].Name != "Shape" || c.BasesSource != "rtti" {
		t.Errorf("Circle bases %+v from %q", c.Bases, c.BasesSource)
	}
	if len(s.VTables) != 1 || len(s.VTables[0].Slots) != 1 {
		t.Errorf("Shape tables %+v", s.VTables)
	}
	for _, m := range s.Methods {
		if m.Sym.Name == "Area" && m.Slot != 0 {
			t.Errorf("Area fills slot %d, want 0", m.Slot)
		}
	}
	n := rep.Count()
	if n.Classes != 2 || n.WithSize != 2 || n.WithBases != 1 || n.WithVTable != 2 || n.Conflicts != 0 {
		t.Errorf("counts %+v", n)
	}
}

func TestHeadersDeriveFromAKnownBaseAndAreFlatWhenItsSizeIsNot(t *testing.T) {
	p := build(t, shape{rtti: true, exportCtors: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, h := range rep.Headers("ds") {
		texts[h.Class.Name] = h.Text
		if h.Path != "include/ds/"+h.Class.Name+".h" || h.Include != "ds/"+h.Class.Name+".h" {
			t.Errorf("paths %q %q", h.Path, h.Include)
		}
	}
	for _, want := range []string{"class Shape\n{", "virtual float Area() const;", "int m_Sides;", "char f8;",
		"float fc;", "int f10;", "int GetSides() const;", "void SetSides(int);", "sizeof(Shape) == 20"} {
		if !strings.Contains(texts["Shape"], want) {
			t.Errorf("Shape header lacks %q:\n%s", want, texts["Shape"])
		}
	}
	for _, want := range []string{"#include \"ds/Shape.h\"", "class Circle : public Shape", "int m_Radius;",
		"sizeof(Circle) == 24"} {
		if !strings.Contains(texts["Circle"], want) {
			t.Errorf("Circle header lacks %q:\n%s", want, texts["Circle"])
		}
	}
	if strings.Contains(texts["Circle"], "m_Sides") || strings.Contains(texts["Circle"], "int f4;") {
		t.Errorf("Circle repeats the base's members:\n%s", texts["Circle"])
	}
	// Without the new-expressions the base's size is unknown, so the derived header is flat.
	p = build(t, shape{rtti: true, exportCtors: true})
	rep, err = Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range rep.Headers("ds") {
		flat := !strings.Contains(h.Text, "public Shape") &&
			strings.Contains(h.Text, "the size of the base Shape is not known")
		if h.Class.Name == "Circle" && !flat {
			t.Errorf("Circle with no known base size:\n%s", h.Text)
		}
	}
}

func TestAConstructorThatStoresAKnownTableIsTiedToItsClassWithoutAName(t *testing.T) {
	p := build(t, shape{exportVTables: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	s, c := find(rep, "Shape"), find(rep, "Circle")
	if s == nil || c == nil {
		t.Fatalf("classes %v", rep.Classes)
	}
	if s.Size != 0x14 || c.Size != 0x18 || !strings.Contains(s.SizeSource, "vtable store") {
		t.Errorf("sizes %d %d, source %q", s.Size, c.Size, s.SizeSource)
	}
	// The constructor chain names the base: Circle's constructor calls Shape's.
	if len(c.Bases) != 1 || c.Bases[0].Name != "Shape" || c.BasesSource != "constructor chain" {
		t.Errorf("Circle bases %+v from %q", c.Bases, c.BasesSource)
	}
	if s.VTableSource != "export" || len(s.VTables[0].Slots) != 1 {
		t.Errorf("Shape tables %+v from %q", s.VTables, s.VTableSource)
	}
}

func TestAnExportedTableForABasesSubObjectIsNotTheTableAtOffsetZero(t *testing.T) {
	// ??_7Shape@@6BExtra@@@ is the table Shape keeps for its Extra base. Without a run-time type record its offset is
	// unknown, so it must not name slots, tie a constructor to Shape, or make Shape's header declare a table pointer.
	p := build(t, shape{exportBaseTable: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	s := find(rep, "Shape")
	if len(s.VTables) != 1 || s.VTables[0].Offset != unknownOffset || s.primaryTable() != nil {
		t.Fatalf("tables %+v", s.VTables)
	}
	for _, m := range s.Methods {
		if m.Slot != -1 {
			t.Errorf("%s fills slot %d from a table whose offset is unknown", m.Sym.Name, m.Slot)
		}
	}
	if s.Size != 0 {
		t.Errorf("Shape has size %d: its constructor stores a table that is not the one at offset 0", s.Size)
	}
	for _, h := range rep.Headers("ds") {
		said := strings.Contains(h.Text, "none of them is the table at offset 0")
		if h.Class == s && (strings.Contains(h.Text, "vf0") || !said) {
			t.Errorf("Shape header:\n%s", h.Text)
		}
	}
}

func TestEveryNewExpressionIsListedWithTheClassItWasTiedToOrNone(t *testing.T) {
	p := build(t, shape{rtti: true, exportCtors: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	want := "site,size,constructor,class,basis\n0x004010b0,20,0x00401030,Shape,name\n" +
		"0x004010c1,24,0x00401070,Circle,name\n"
	if got := rep.CSVSites(); got != want {
		t.Errorf("newsites.csv:\n%s\nwant\n%s", got, want)
	}
	p = build(t, shape{}) // no names, no tables: nothing ties a constructor to a class
	rep, err = Build(p.img, Options{Reader: msvc.Family{}, OperatorNew: []uint32{p.addr["New"]}})
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.CSVSites(); !strings.Contains(got, "0x00401030,,\n") || len(rep.Sites) != 2 {
		t.Errorf("without a name for the constructors the sites are listed and tied to none:\n%s", got)
	}
}

// smallImage is a program whose exports are the given names, each a function of one getter's code.
func smallImage(t *testing.T, names ...string) *pe.Image {
	t.Helper()
	text := make([]byte, 0x100)
	var exports []x86fixture.ExportEntry
	for i, n := range names {
		copy(text[0x10*i:], []byte{0x8B, 0x41, 0x04, 0xC3})
		va := 0x401000 + uint32(0x10*i) //nolint:gosec // G115: a small test index
		exports = append(exports, x86fixture.ExportEntry{Name: n, VA: va})
	}
	img, err := pe.Parse(x86fixture.PEWithExports(base, text, nil, exports))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestAClassIsAStructWhenASignatureThatNamesItSaysSo(t *testing.T) {
	rep, err := Build(smallImage(t, "?Take@Foo@@QAEXPAUBar@@@Z", "?Peek@Foo@@QAEXPAVBaz@@@Z", "?Get@Bar@@QBEHXZ",
		"?Get@Baz@@QBEHXZ"), Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	if find(rep, "Bar").Kind != "struct" || find(rep, "Baz").Kind != "class" {
		t.Errorf("Bar is %q and Baz is %q, want struct and class", find(rep, "Bar").Kind, find(rep, "Baz").Kind)
	}
	for _, h := range rep.Headers("ds") {
		if h.Class.Name == "Bar" && !strings.Contains(h.Text, "struct Bar\n{") {
			t.Errorf("Bar header:\n%s", h.Text)
		}
		forwards := strings.Contains(h.Text, "struct Bar;") && strings.Contains(h.Text, "class Baz;")
		if h.Class.Name == "Foo" && !forwards {
			t.Errorf("Foo header does not forward declare with the kinds the names give:\n%s", h.Text)
		}
	}
}

func TestAMethodThatNamesATypeNestedInAClassOfTheReportIsNotDeclared(t *testing.T) {
	rep, err := Build(smallImage(t, "?Roll@Grid@@QAEXW4eKind@Grid@@@Z", "?Get@Grid@@QBEHXZ"),
		Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	headers := rep.Headers("ds")
	if len(headers) != 1 || headers[0].Declared != 1 || headers[0].NotDeclared != 1 {
		t.Fatalf("headers %+v", headers)
	}
	why := "Roll: its signature uses Grid::eKind"
	if strings.Contains(headers[0].Text, "Roll") && !strings.Contains(headers[0].Text, why) {
		t.Errorf("Roll is declared or its omission is not explained:\n%s", headers[0].Text)
	}
	for _, r := range rep.Rows(headers) {
		if r.Name == "Roll" && r.Declared || r.Name == "Get" && !r.Declared {
			t.Errorf("row %s Declared = %v", r.Name, r.Declared)
		}
	}
}

func TestAMemberIsNotTypedFromAMethodTheHeaderCannotDeclare(t *testing.T) {
	// SetKind takes Grid::eKind, a type nested in the class Grid: the member it sets stays an int.
	rep, err := Build(smallImage(t, "?SetKind@Grid@@QAEXW4eKind@1@@Z", "?Peek@Grid@@QBE?AUPoint@@XZ"),
		Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Classes {
		if c.Name == "Grid" {
			if typ, _, ok := field(c, 4); ok && typ != "int" {
				t.Errorf("the member at +4 is typed %q from a method the header does not declare", typ)
			}
		}
	}
}

func TestAClassNestedInAnotherClassOfTheReportHasNoHeaderAndANamespaceClassHasOne(t *testing.T) {
	rep, err := Build(smallImage(t, "?Get@Inner@Outer@@QBEHXZ", "?Get@Outer@@QBEHXZ", "?Get@Thing@ns@@QBEHXZ"),
		Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]bool{}
	for _, h := range rep.Headers("ds") {
		headers[h.Class.Name] = true
	}
	if headers["Outer::Inner"] || !headers["Outer"] || !headers["ns::Thing"] {
		t.Errorf("headers %v: Outer::Inner is nested in a class, ns is only a namespace", headers)
	}
	if got := find(rep, "Outer::Inner").NoHeader; got != "nested in the class Outer" {
		t.Errorf("NoHeader %q", got)
	}
	if n := rep.Count().NoHeader; n != 1 {
		t.Errorf("%d classes without a header, want 1", n)
	}
}

func TestWithNoNamedOperatorNewTheGivenAddressIsUsedAndTheLikeliestAreListed(t *testing.T) {
	p := build(t, shape{rtti: true, exportCtors: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.NewSites != 0 || find(rep, "Shape").Size != 0 {
		t.Errorf("sites %d, size %d: with no operator new nothing is claimed", rep.NewSites, find(rep, "Shape").Size)
	}
	if len(rep.NewCandidates) != 1 || rep.NewCandidates[0].Address != p.addr["New"] || rep.NewCandidates[0].Sites != 2 {
		t.Errorf("candidates %+v, want the unnamed New with 2 sites", rep.NewCandidates)
	}
	rep, err = Build(p.img, Options{Reader: msvc.Family{}, OperatorNew: []uint32{p.addr["New"]}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OperatorNewSource != "given with --operator-new" || find(rep, "Shape").Size != 0x14 {
		t.Errorf("source %q, size %d", rep.OperatorNewSource, find(rep, "Shape").Size)
	}
}

func TestTwoSizesForOneClassAreBothReportedAndNeitherIsClaimed(t *testing.T) {
	c := &Class{Name: "X", Evidence: []SizeEvidence{
		{Size: 8, Site: 0x401000, Ctor: 0x402000, Basis: "name"},
		{Size: 12, Site: 0x401100, Ctor: 0x402000, Basis: "name"},
		{Size: 16, Site: 0x401200, Ctor: 0x402100, Basis: "calls"},
	}}
	c.settleSize()
	const seen = "several sizes seen: 8 at 0x401000, 12 at 0x401100"
	if c.Size != 0 || len(c.Notes) != 2 || !strings.Contains(c.Notes[0], seen) ||
		!strings.Contains(c.Notes[1], "inferred") {
		t.Errorf("size %d notes %q", c.Size, c.Notes)
	}
}

func TestTypeHintsComeFromSignaturesThatNameAMemberTheHeaderCanDeclare(t *testing.T) {
	for _, c := range []struct {
		raw   string
		typ   string
		width int
	}{
		{"?IsOn@Shape@@QBE_NXZ", "bool", 1},
		{"?GetMask@Shape@@QBEIXZ", "unsigned int", 4},
		{"?GetName@Shape@@QBEPBDXZ", "const char*", 4},
		{"?SetOwner@Shape@@QAEXPBUTag_@@@Z", "const Tag_*", 4},
		{"?SetKind@Shape@@QAEXW4eKind@@@Z", "enum eKind", 4},
		{"?GetRatio@Shape@@QBENXZ", "double", 8},
		{"?GetNode@Shape@@QBEAAUPoint@@XZ", "", 0},
		{"?GetOrigin@Shape@@QBE?AUPoint@@XZ", "", 0},
		{"?SetPair@Shape@@QAEXHH@Z", "", 0},
		{"?Reset@Shape@@QAEXXZ", "", 0},
		{"?SetBox@Shape@@QAEXU?$Box@H@@@Z", "", 0},
		{"?SetCallback@Shape@@QAEXP6AXH@Z@Z", "", 0},
	} {
		sym, err := msvc.Family{}.Demangle(c.raw)
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		if typ, width := typeHint(sym); typ != c.typ || width != c.width {
			t.Errorf("%s: type %q width %d, want %q %d", c.raw, typ, width, c.typ, c.width)
		}
	}
}

func TestPropertyNamesComeOnlyFromGettersAndSetters(t *testing.T) {
	for _, c := range []struct {
		raw, want string
	}{
		{"?GetSides@Shape@@QBEHXZ", "Sides"},
		{"?SetSides@Shape@@QAEXH@Z", "Sides"},
		{"?IsBig@Shape@@QBE_NXZ", "IsBig"},
		{"?HasEdge@Shape@@QBE_NXZ", "HasEdge"},
		{"?Getaway@Shape@@QBEHXZ", ""},
		{"?GetSides@Shape@@QBEHH@Z", ""},
		{"?SetSides@Shape@@QAEHH@Z", ""},
		{"?Reset@Shape@@QAEXXZ", ""},
	} {
		sym, err := msvc.Family{}.Demangle(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := property(sym); got != c.want {
			t.Errorf("%s: property %q, want %q", c.raw, got, c.want)
		}
	}
}
