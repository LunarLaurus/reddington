package classes

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family/msvc"
	"reddington/internal/adapters/x86/layout"
)

// unnamed builds the program with no run-time type records, no exported tables or constructors and an unnamed operator
// new given by address, as a program linked with the static run-time library and built without /GR is.
func unnamed(t *testing.T, s shape) (*program, *Report) {
	t.Helper()
	p := build(t, s)
	rep, err := Build(p.img, Options{Reader: msvc.Family{}, OperatorNew: []uint32{p.addr["New"]}})
	if err != nil {
		t.Fatal(err)
	}
	return p, rep
}

// tables returns Shape's and Circle's tables, in that order: the report sorts them by address, and Shape's is written
// first.
func tables(t *testing.T, rep *Report) (shapeTable, circleTable *Table) {
	t.Helper()
	if len(rep.Tables) != 2 {
		t.Fatalf("tables %+v, want Shape's and Circle's", rep.Tables)
	}
	return rep.Tables[0], rep.Tables[1]
}

func TestUnnamedTablesAreTiedToTheOneClassTheirVirtualSlotsName(t *testing.T) {
	p, rep := unnamed(t, shape{overrideArea: true})
	st, ct := tables(t, rep)
	if st.Class != "Shape" || st.Basis != "slot export" || ct.Class != "Circle" || ct.Basis != "slot export" {
		t.Fatalf("tables %+v %+v", st, ct)
	}
	if len(st.Slots) != 1 || len(ct.Slots) != 1 || st.Slots[0] != p.addr["Area"] ||
		ct.Slots[0] != p.addr["CircleArea"] {
		t.Errorf("slots %#x %#x: the tables sit back to back and each has one slot", st.Slots, ct.Slots)
	}
	s, c := find(rep, "Shape"), find(rep, "Circle")
	if s.Size != 0x14 || c.Size != 0x18 || !strings.Contains(c.SizeSource, "slot export") {
		t.Errorf("sizes %d %d, source %q", s.Size, c.Size, c.SizeSource)
	}
	if s.VTableSource != "slot export" || len(c.VTables) != 1 || c.VTables[0].Addr != ct.Addr {
		t.Errorf("Shape tables from %q, Circle tables %+v", s.VTableSource, c.VTables)
	}
	if len(c.Bases) != 1 || c.Bases[0].Name != "Shape" || c.BasesSource != "constructor chain" {
		t.Errorf("Circle bases %+v from %q", c.Bases, c.BasesSource)
	}
	if len(ct.Bases) != 1 || ct.Bases[0].Addr != st.Addr || ct.Bases[0].Ctor != p.addr["ShapeCtor"] {
		t.Errorf("Circle's table bases %+v", ct.Bases)
	}
	for _, m := range c.Methods {
		if m.Sym.Name == "Area" && m.Slot != 0 {
			t.Errorf("Circle::Area fills slot %d, want 0", m.Slot)
		}
	}
	if got := rep.CSVSites(); !strings.Contains(got, "0x004010c1,24,0x00401070,Circle,slot export\n") {
		t.Errorf("newsites.csv:\n%s", got)
	}
	n := rep.CountTables()
	if n.Tables != 2 || n.BySlots != 2 || n.WithSize != 2 || n.WithBase != 1 || n.Unattributed != 0 {
		t.Errorf("table counts %+v", n)
	}
	for _, chk := range rep.SizeChecks() {
		if chk.Contradicted {
			t.Errorf("%s: size %d contradicted by a member ending at %d", chk.Class.Name, chk.Class.Size, chk.End)
		}
	}
}

func TestATableWhoseSlotsAreInheritedNamesTheBaseOrADerivedClassAndIsNotTied(t *testing.T) {
	// Circle overrides nothing: both tables hold Shape::Area, so a table that names Shape is Shape's or a derived one.
	_, rep := unnamed(t, shape{})
	st, ct := tables(t, rep)
	for _, tb := range []*Table{st, ct} {
		if tb.Class != "" || !strings.Contains(tb.Note, "Shape or a class derived from it: 2 tables") {
			t.Errorf("table %#x: class %q note %q", tb.Addr, tb.Class, tb.Note)
		}
	}
	if find(rep, "Shape").Size != 0 || find(rep, "Circle").Size != 0 {
		t.Error("a size was claimed through a table that was not tied")
	}
	if len(st.Sizes) != 1 || st.Sizes[0].Size != 0x14 || len(ct.Sizes) != 1 || ct.Sizes[0].Size != 0x18 {
		t.Errorf("the tables keep their sizes: %+v %+v", st.Sizes, ct.Sizes)
	}
	if n := rep.CountTables(); n.Derived != 2 || n.WithSize != 2 || n.BySlots != 0 {
		t.Errorf("table counts %+v", n)
	}
	csv := rep.CSVTables()
	if !strings.Contains(csv, ",20,0x004010b0,8,") || !strings.Contains(csv, " (constructor chain)") {
		t.Errorf("tables.csv lacks the size, the site, the extent or the base:\n%s", csv)
	}
}

func TestASlotAtAnExportedFunctionThatIsNotVirtualNamesNoClass(t *testing.T) {
	// The linker folded Circle's virtual function with the body of the non-virtual Circle::GetOuter.
	p, rep := unnamed(t, shape{circleSlot: 0x401100})
	st, ct := tables(t, rep)
	if ct.Class != "" || ct.Folded != 1 || len(ct.Named) != 0 || ct.Slots[0] != p.addr["GetOuter"] {
		t.Errorf("Circle's table %+v", ct)
	}
	if st.Class != "Shape" || find(rep, "Circle").Size != 0 {
		t.Errorf("Shape's table %+v, Circle size %d", st, find(rep, "Circle").Size)
	}
	if n := rep.CountTables(); n.Unattributed != 1 || n.BySlots != 1 {
		t.Errorf("table counts %+v", n)
	}
}

func TestTheLastTableAConstructorStoresIsItsOwnAndAnEarlierOneAnInlinedBase(t *testing.T) {
	_, rep := unnamed(t, shape{overrideArea: true, circleCtor: "inline"})
	st, ct := tables(t, rep)
	if len(ct.Ctors) != 1 || len(st.Ctors) != 1 || ct.Class != "Circle" {
		t.Fatalf("Shape's table %+v, Circle's %+v", st, ct)
	}
	if len(ct.Bases) != 1 || ct.Bases[0].Addr != st.Addr || ct.Bases[0].Basis != "inlined constructor" {
		t.Errorf("Circle's table bases %+v", ct.Bases)
	}
	c := find(rep, "Circle")
	if c.Size != 0x18 || len(c.Bases) != 1 || c.Bases[0].Name != "Shape" || c.BasesSource != "inlined constructor" {
		t.Errorf("Circle size %d bases %+v from %q", c.Size, c.Bases, c.BasesSource)
	}
	if s := find(rep, "Shape"); s.Size != 0x14 || len(s.Notes) != 0 {
		t.Errorf("Shape size %d notes %q", s.Size, s.Notes)
	}
}

func TestACallMadeAfterTheOwnStoreIsNoBaseConstructor(t *testing.T) {
	_, rep := unnamed(t, shape{overrideArea: true, circleCtor: "after"})
	_, ct := tables(t, rep)
	if c := find(rep, "Circle"); len(c.Bases) != 0 || len(ct.Bases) != 0 {
		t.Errorf("Circle bases %+v, its table's %+v: the call comes after the store", c.Bases, ct.Bases)
	}
}

func TestTheConstructorOfABaseThatIsNeverNewedIsFoundThroughTheChain(t *testing.T) {
	_, rep := unnamed(t, shape{overrideArea: true, news: 2})
	st, ct := tables(t, rep)
	if st.Class != "Shape" || len(st.Sizes) != 0 || ct.Class != "Circle" {
		t.Fatalf("Shape's table %+v, Circle's %+v", st, ct)
	}
	if c := find(rep, "Circle"); len(c.Bases) != 1 || c.Bases[0].Name != "Shape" {
		t.Errorf("Circle bases %+v", c.Bases)
	}
	if n := rep.CountTables(); n.WithSize != 1 || n.Tables != 2 {
		t.Errorf("table counts %+v", n)
	}
}

func TestATableEndsWhereTheCodeRefersToTheNextOne(t *testing.T) {
	// Circle is never newed, so its constructor is not found; it still names its table, which follows Shape's.
	_, rep := unnamed(t, shape{overrideArea: true, news: 1})
	if len(rep.Tables) != 1 {
		t.Fatalf("tables %+v", rep.Tables)
	}
	st := rep.Tables[0]
	if len(st.Slots) != 1 || st.Class != "Shape" || len(st.Named) != 1 {
		t.Errorf("Shape's table %+v runs into Circle's", st)
	}
}

func TestTwoSizesForOneTableAreReportedAndNoSizeIsClaimed(t *testing.T) {
	_, rep := unnamed(t, shape{overrideArea: true, news: 3})
	_, ct := tables(t, rep)
	if got := ct.sizes(); len(got) != 2 || got[0] != 0x18 || got[1] != 0x1c || len(ct.Sizes) != 2 {
		t.Errorf("Circle's table sizes %v from %+v", got, ct.Sizes)
	}
	c := find(rep, "Circle")
	if c.Size != 0 || len(c.Notes) != 1 || !strings.Contains(c.Notes[0], "several sizes seen: 24 at 0x4010c1, 28 at") {
		t.Errorf("Circle size %d notes %q", c.Size, c.Notes)
	}
	if n := rep.CountTables(); n.SizeConflicts != 1 || n.WithSize != 1 {
		t.Errorf("table counts %+v", n)
	}
	if n := rep.Count(); n.SizeConflicts != 1 || n.WithSize != 1 {
		t.Errorf("class counts %+v", n)
	}
}

func TestASizeBelowAMemberIsContradicted(t *testing.T) {
	// Shape::Area reads a float at +0xc, so a 12-byte Shape is impossible; the constructor writes up to +8 only.
	_, rep := unnamed(t, shape{overrideArea: true, shapeSize: 0x0c})
	var got []SizeCheck
	for _, c := range rep.SizeChecks() {
		if c.Contradicted {
			got = append(got, c)
		}
	}
	if len(got) != 1 || got[0].Class.Name != "Shape" || got[0].End != 0x10 {
		t.Errorf("contradicted %+v", got)
	}
	if n := rep.CountTables(); n.Contradicted != 0 {
		t.Errorf("the constructors write within the sizes: %+v", n)
	}
	_, rep = unnamed(t, shape{overrideArea: true, shapeSize: 0x06})
	if n := rep.CountTables(); n.Contradicted != 1 {
		t.Errorf("Shape's constructor writes +4 to +8 of a 6-byte object: %+v", n)
	}
}

func TestATableThatNamesOnlyAClassWithANamedTableIsADerivedClasssTable(t *testing.T) {
	// Shape's table is exported; Circle's is not and holds only Shape::Area. Shape's constructor is not found (Circle's
	// calls it after its own store), so the only table found names Shape, and Shape already has its table.
	_, rep := unnamed(t, shape{exportShapeTable: true, circleCtor: "after", news: 2})
	if len(rep.Tables) != 1 {
		t.Fatalf("tables %+v", rep.Tables)
	}
	if ct := rep.Tables[0]; ct.Class != "" || !strings.Contains(ct.Note, "2 tables name it") {
		t.Errorf("Circle's table %+v", ct)
	}
	if s := find(rep, "Shape"); len(s.VTables) != 1 || s.VTableSource != "export" || s.Size != 0 {
		t.Errorf("Shape tables %+v from %q, size %d", s.VTables, s.VTableSource, s.Size)
	}
}

func TestSlotsOfSeveralClassesNameNoneAndATableNamingTwoIsNotTied(t *testing.T) {
	sym := func(raw string) *Method {
		s, err := msvc.Family{}.Demangle(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &Method{Sym: s, Slot: -1}
	}
	methodsAt := map[uint32][]*Method{
		0x401000: {sym("?Area@Shape@@UBEMXZ")},
		0x401010: {sym("?Area@Circle@@UBEMXZ")},
		0x401020: {sym("?Area@Square@@UBEMXZ"), sym("?Area@Oval@@UBEMXZ")}, // one folded body, two classes
	}
	rep := &Report{Tables: []*Table{
		{Addr: 0x500000, Slots: []uint32{0x401000, 0x401010}},
		{Addr: 0x500010, Slots: []uint32{0x401020}},
	}}
	classOf := func(n string) *Class { t.Fatalf("no table names one class, yet %s was tied", n); return nil }
	rep.attribute(methodsAt, map[uint32]*Class{}, classOf)
	two, folded := rep.Tables[0], rep.Tables[1]
	if two.Class != "" || two.Note != "the slots name Circle, Shape; not resolved" {
		t.Errorf("table naming two classes %+v", two)
	}
	if folded.Class != "" || folded.Folded != 1 || len(folded.Named) != 0 {
		t.Errorf("table at a body of two classes %+v", folded)
	}
	if n := rep.CountTables(); n.Conflicting != 1 || n.Unattributed != 1 {
		t.Errorf("table counts %+v", n)
	}
}

func TestTwoBasesFromTheChainsOfOneClassAreANoteAndNeitherIsClaimed(t *testing.T) {
	c, x, y := &Class{Name: "C"}, &Class{Name: "X"}, &Class{Name: "Y"}
	stores := map[uint32]ctorStore{
		0x401000: {own: 0x500000, chain: []uint32{0x402000}},
		0x401100: {own: 0x500000, chain: []uint32{0x402100}},
		0x402000: {own: 0x500010},
		0x402100: {own: 0x500020},
	}
	vtableOf := map[uint32]*Class{0x500000: c, 0x500010: x, 0x500020: y}
	known := map[uint32]*Class{0x401000: c, 0x401100: c}
	rep := &Report{}
	rep.chainBases(known, stores, vtableOf, func(uint32) layout.Result { return layout.Result{} })
	if len(c.Bases) != 0 || len(c.Notes) != 1 || c.Notes[0] != "constructor chains name several bases: X, Y" {
		t.Errorf("bases %+v notes %q", c.Bases, c.Notes)
	}
}

func TestABaseFoundByTheChainAndByAnInlinedStoreIsTheChains(t *testing.T) {
	// One constructor stores X's table itself; another calls X's constructor. The map of constructors has no order, so
	// the basis must not depend on which is read first: the loop reads them in both orders, almost surely.
	for i := 0; i < 300; i++ {
		c, x := &Class{Name: "C"}, &Class{Name: "X"}
		stores := map[uint32]ctorStore{
			0x401000: {own: 0x500000, inlined: []uint32{0x500010}},
			0x401100: {own: 0x500000, chain: []uint32{0x402000}},
			0x402000: {own: 0x500010},
		}
		vtableOf := map[uint32]*Class{0x500000: c, 0x500010: x}
		known := map[uint32]*Class{0x401000: c, 0x401100: c}
		(&Report{}).chainBases(known, stores, vtableOf, func(uint32) layout.Result { return layout.Result{} })
		if len(c.Bases) != 1 || c.Bases[0].Name != "X" || c.BasesSource != "constructor chain" {
			t.Fatalf("bases %+v from %q", c.Bases, c.BasesSource)
		}
	}
}

func TestOwnStoreKeepsTheLastTableByAddressAndTheCallsBeforeIt(t *testing.T) {
	isTable := func(v uint32) bool { return v >= 0x500000 }
	r := layout.Result{
		Accesses: []layout.Access{
			{Offset: 0, Width: 4, Write: true, HasValue: true, Value: 0x500010, Site: 0x401020},
			{Offset: 0, Width: 4, Write: true, HasValue: true, Value: 0x500000, Site: 0x401010},
			{Offset: 0, Width: 4, Write: true, HasValue: true, Value: 0x1234, Site: 0x401030}, // not a table
			{Offset: 8, Width: 2, Write: true, HasValue: true, Value: 0, Site: 0x401008},
		},
		ThisCalls:     []uint32{0x402000, 0x403000},
		ThisCallSites: []uint32{0x401000, 0x401040},
	}
	st, ok := ownStore(r, isTable)
	if !ok || st.own != 0x500010 || st.site != 0x401020 || st.extent != 10 {
		t.Fatalf("store %+v", st)
	}
	if len(st.inlined) != 1 || st.inlined[0] != 0x500000 || len(st.chain) != 1 || st.chain[0] != 0x402000 {
		t.Errorf("inlined %#x chain %#x", st.inlined, st.chain)
	}
}
