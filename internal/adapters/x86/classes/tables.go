package classes

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/layout"
	"reddington/internal/adapters/x86/pe"
)

// TableBase is a table stored in the object before the constructor stores its own: the table of a base class.
type TableBase struct {
	// Addr is the base's table. Ctor is the base constructor that stores it, or 0 when the store is inlined.
	Addr, Ctor uint32
	// Basis is "constructor chain" (the constructor calls Ctor on the same object before its own store) or "inlined
	// constructor" (the constructor itself stores Addr first).
	Basis string
}

// Table is a virtual function table found from a constructor's store of its address into the object's first word.
// Many have no name in the program: they are listed by address, and a class is given only where the slots say which.
type Table struct {
	// Addr is the address of slot 0 and Slots the code addresses of the entries, up to the next table.
	Addr  uint32
	Slots []uint32
	// Ctors are the constructors that store the table as the object's own.
	Ctors []uint32
	// Class is the class the table belongs to, or "" when nothing says. Basis says how it was tied: "export" or "rtti"
	// (the program names the table), or "slot export" (its slots hold exported virtual functions of that class only,
	// and no other table's slots name the class).
	Class, Basis string
	// Named are the classes whose exported virtual functions fill slots, sorted.
	Named []string
	// Folded counts the slots at an exported function that names no single class as a virtual one: a body the linker
	// folded with a non-virtual function, or with the virtual functions of several classes.
	Folded int
	// Note says why a table whose slots name a class was not tied to it.
	Note string
	// Sizes are the sizes of the new-expressions that call one of Ctors.
	Sizes []SizeEvidence
	// Bases are the tables the constructors store, or have stored, before their own.
	Bases []TableBase
	// Extent is the end of the furthest member the constructors write, in bytes from the object's start.
	Extent int
}

// ctorStore is what one constructor does with the object's first word.
type ctorStore struct {
	own, site uint32 // the last table stored at offset 0, and where
	inlined   []uint32
	chain     []uint32 // calls on the same object before the own store
	extent    int
}

// ownStore reads a constructor's scan: its own table is the last table address it stores into the object's first
// word. An earlier store of another table is an inlined base constructor's, and a call made on the object before the
// own store may be a base constructor.
func ownStore(r layout.Result, isTable func(uint32) bool) (ctorStore, bool) {
	var st ctorStore
	found := false
	var all []layout.Access
	for _, a := range r.Accesses {
		if a.Write && !a.Indexed && !a.Address && int(a.Offset)+a.Width > st.extent {
			st.extent = int(a.Offset) + a.Width
		}
		if !a.Write || a.Offset != 0 || a.Width != 4 || !a.HasValue || a.Indexed {
			continue
		}
		v := uint32(a.Value) //nolint:gosec // G115: a stored address
		if !isTable(v) {
			continue
		}
		all = append(all, a)
		if !found || a.Site > st.site {
			st.own, st.site, found = v, a.Site, true
		}
	}
	if !found {
		return ctorStore{}, false
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Site < all[j].Site })
	for _, a := range all {
		if v := uint32(a.Value); v != st.own && !slices.Contains(st.inlined, v) { //nolint:gosec // G115: an address
			st.inlined = append(st.inlined, v)
		}
	}
	for i, target := range r.ThisCalls {
		if i < len(r.ThisCallSites) && r.ThisCallSites[i] < st.site {
			st.chain = append(st.chain, target)
		}
	}
	return st, true
}

// codeSections returns the bytes of every section the loader maps executable or marks as code.
func codeSections(img *pe.Image) [][]byte {
	const code, execute = 0x20, 0x20000000
	var out [][]byte
	for _, s := range img.Sections {
		if s.Characteristics&(code|execute) == 0 {
			continue
		}
		n := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < n {
			n = s.VirtualSize
		}
		if b, err := img.ReadAt(s.VA, int(n)); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// codeReferences returns the addresses of want that a 4-byte word of the code holds, read at every byte offset. A
// constructor or destructor the scan did not reach still names its table this way, and a table without run-time type
// records sits right after its neighbour: the reference is where the neighbour ends.
func codeReferences(img *pe.Image, want map[uint32]bool) map[uint32]bool {
	out := map[uint32]bool{}
	if len(want) == 0 {
		return out
	}
	for _, b := range codeSections(img) {
		for i := 0; i+4 <= len(b); i++ {
			if w := binary.LittleEndian.Uint32(b[i:]); want[w] {
				out[w] = true
			}
		}
	}
	return out
}

// findTables finds the table each constructor stores, follows the constructor chains to the base constructors, ends
// every table at the next one, and ties a table to a class where the exported virtual functions in its slots name one
// class and no other table's slots name it. It returns the stores by constructor.
func (rep *Report) findTables(img *pe.Image, opts Options, sites []family.NewSite, scan func(uint32) layout.Result,
	methodsAt map[uint32][]*Method, vtableOf map[uint32]*Class, classOf func(string) *Class) map[uint32]ctorStore {
	isTable := func(v uint32) bool {
		return img.InitialisedData(v, 4) && len(opts.Reader.VTableSlots(img, v)) > 0
	}
	stores := map[uint32]ctorStore{}
	var queue []uint32
	for _, s := range sites {
		queue = append(queue, s.Ctor)
	}
	seen := map[uint32]bool{}
	for len(queue) > 0 {
		addr := queue[0]
		queue = queue[1:]
		if seen[addr] {
			continue
		}
		seen[addr] = true
		st, ok := ownStore(scan(addr), isTable)
		if !ok {
			continue
		}
		stores[addr] = st
		queue = append(queue, st.chain...) // a base constructor: an abstract base is never the subject of a new
	}
	byAddr := map[uint32]*Table{}
	table := func(a uint32) *Table {
		t := byAddr[a]
		if t == nil {
			t = &Table{Addr: a}
			byAddr[a] = t
			rep.Tables = append(rep.Tables, t)
		}
		return t
	}
	ctorsOf := make([]uint32, 0, len(stores))
	for a := range stores {
		ctorsOf = append(ctorsOf, a)
	}
	sort.Slice(ctorsOf, func(i, j int) bool { return ctorsOf[i] < ctorsOf[j] })
	for _, a := range ctorsOf {
		st := stores[a]
		t := table(st.own)
		t.Ctors = append(t.Ctors, a)
		t.Extent = max(t.Extent, st.extent)
		for _, in := range st.inlined {
			t.addBase(TableBase{Addr: in, Basis: "inlined constructor"})
		}
		for _, c := range st.chain {
			if b, ok := stores[c]; ok {
				t.addBase(TableBase{Addr: b.own, Ctor: c, Basis: "constructor chain"})
				break // the first call on the same object that stores a table is the base constructor
			}
		}
	}
	sort.Slice(rep.Tables, func(i, j int) bool { return rep.Tables[i].Addr < rep.Tables[j].Addr })
	rep.endTables(img, opts, vtableOf)
	rep.attribute(methodsAt, vtableOf, classOf)
	return stores
}

// addBase adds b unless the table already has that base.
func (t *Table) addBase(b TableBase) {
	for _, x := range t.Bases {
		if x.Addr == b.Addr {
			return
		}
	}
	t.Bases = append(t.Bases, b)
}

// endTables reads the slots of every table found and ends each at the next table: one found, one the names give, or
// an address inside it that the code refers to.
func (rep *Report) endTables(img *pe.Image, opts Options, vtableOf map[uint32]*Class) {
	bounds := map[uint32]bool{}
	for a := range vtableOf {
		bounds[a] = true
	}
	for _, c := range rep.Classes {
		for _, t := range c.VTables {
			bounds[t.Addr] = true
		}
	}
	inside := map[uint32]bool{}
	for _, t := range rep.Tables {
		bounds[t.Addr] = true
		t.Slots = opts.Reader.VTableSlots(img, t.Addr)
		for k := 1; k < len(t.Slots); k++ {
			inside[t.Addr+uint32(4*k)] = true //nolint:gosec // G115: a small slot index
		}
	}
	for a := range codeReferences(img, inside) {
		bounds[a] = true
	}
	for _, t := range rep.Tables {
		for k := 1; k < len(t.Slots); k++ {
			if bounds[t.Addr+uint32(4*k)] { //nolint:gosec // G115: a small slot index
				t.Slots = t.Slots[:k]
				break
			}
		}
	}
}

// attribute names the class of each table: the one the program's names give, or the one class whose exported virtual
// functions fill its slots when no other table's slots name that class. A slot of an inherited function names the base,
// so a class that several tables name is the class of one of them or a base of the others, and none is tied.
func (rep *Report) attribute(methodsAt map[uint32][]*Method, vtableOf map[uint32]*Class, classOf func(string) *Class) {
	naming := map[string]int{}
	for _, t := range rep.Tables {
		if c := vtableOf[t.Addr]; c != nil {
			t.Class, t.Basis = c.Name, c.VTableSource
		}
		names := map[string]bool{}
		for _, slot := range t.Slots {
			virtual := map[string]bool{}
			for _, m := range methodsAt[slot] {
				if m.Sym.Virtual {
					virtual[m.Sym.Class()] = true
				}
			}
			switch {
			case len(virtual) == 1:
				for n := range virtual {
					names[n] = true
				}
			case len(methodsAt[slot]) > 0:
				t.Folded++
			}
		}
		for n := range names {
			t.Named = append(t.Named, n)
			naming[n]++
		}
		sort.Strings(t.Named)
	}
	for _, c := range rep.Classes {
		if len(c.VTables) > 0 {
			naming[c.Name]++ // a class with a named table: a table that names only it is a derived class's
		}
	}
	for _, t := range rep.Tables {
		switch {
		case t.Class != "":
		case len(t.Named) > 1:
			t.Note = "the slots name " + strings.Join(t.Named, ", ") + "; not resolved"
		case len(t.Named) == 1 && naming[t.Named[0]] > 1:
			t.Note = fmt.Sprintf("%s or a class derived from it: %d tables name it", t.Named[0], naming[t.Named[0]])
		case len(t.Named) == 1:
			c := classOf(t.Named[0])
			t.Class, t.Basis = c.Name, "slot export"
			c.VTables = append(c.VTables, family.VTable{Addr: t.Addr, Slots: t.Slots})
			c.VTableSource = "slot export"
			vtableOf[t.Addr] = c
			for slot, target := range t.Slots {
				for _, m := range methodsAt[target] {
					if m.Slot < 0 && m.Sym.Class() == c.Name {
						m.Slot = slot
					}
				}
			}
		}
	}
}

// tieByTables ties the constructor of each new-expression to the class of the table it stores, and gives every table
// the sizes of the new-expressions whose constructor stores it.
func (rep *Report) tieByTables(sites []family.NewSite, stores map[uint32]ctorStore, known map[uint32]*Class,
	basis map[uint32]string, vtableOf map[uint32]*Class) {
	byAddr := map[uint32]*Table{}
	for _, t := range rep.Tables {
		byAddr[t.Addr] = t
	}
	for _, s := range sites {
		st, ok := stores[s.Ctor]
		if !ok {
			continue
		}
		t := byAddr[st.own]
		t.Sizes = append(t.Sizes, SizeEvidence{Size: s.Size, Site: s.Site, Ctor: s.Ctor, Basis: "new-expression"})
		if known[s.Ctor] != nil {
			continue
		}
		if c := vtableOf[st.own]; c != nil {
			known[s.Ctor] = c
			basis[s.Ctor] = "vtable store"
			if t.Basis == "slot export" {
				basis[s.Ctor] = "slot export"
			}
		}
	}
}

// chainBases gives each class tied to a constructor the base its constructors' chains name: the class of the table a
// base constructor stores, or of a known constructor called on the object. Bases from run-time type records stand;
// two different bases are a note, and neither is claimed.
func (rep *Report) chainBases(known map[uint32]*Class, stores map[uint32]ctorStore, vtableOf map[uint32]*Class,
	scan func(uint32) layout.Result) {
	found := map[*Class]map[string]string{} // class -> base name -> basis
	add := func(c, b *Class, how string) {
		if b == nil || b == c {
			return
		}
		if found[c] == nil {
			found[c] = map[string]string{}
		}
		if found[c][b.Name] == "constructor chain" {
			return // a base found both ways is reported by the chain, whatever order the constructors come in
		}
		found[c][b.Name] = how
	}
	for addr, c := range known {
		if c.BasesSource == "rtti" {
			continue
		}
		if st, ok := stores[addr]; ok {
			for _, in := range st.inlined {
				add(c, vtableOf[in], "inlined constructor")
			}
			for _, target := range st.chain {
				if b, ok := stores[target]; ok {
					add(c, vtableOf[b.own], "constructor chain")
					break
				}
				if b := known[target]; b != nil {
					add(c, b, "constructor chain")
					break
				}
			}
			continue
		}
		for _, target := range scan(addr).ThisCalls {
			if b := known[target]; b != nil && b != c {
				add(c, b, "constructor chain")
				break
			}
		}
	}
	for c, bases := range found {
		names := make([]string, 0, len(bases))
		for n := range bases {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(names) > 1 {
			c.Notes = append(c.Notes, "constructor chains name several bases: "+strings.Join(names, ", "))
			continue
		}
		c.Bases = []family.Base{{Name: names[0]}}
		c.BasesSource = bases[names[0]]
	}
}

// SizeCheck compares a class's size with the end of its last member.
type SizeCheck struct {
	Class *Class
	// End is where the last member the methods read ends; Contradicted is true when it lies past the size.
	End          int
	Contradicted bool
}

// SizeChecks compares the size of every class that has one with the members its methods read. A member past the end
// contradicts the size; a member inside it only fails to contradict it.
func (rep *Report) SizeChecks() []SizeCheck {
	var out []SizeCheck
	for _, c := range rep.Classes {
		if c.Size == 0 {
			continue
		}
		end := 0
		for _, f := range c.Layout.Fields {
			end = max(end, int(f.Offset)+f.Width)
		}
		out = append(out, SizeCheck{Class: c, End: end, Contradicted: end > c.Size})
	}
	return out
}

// TableCounts are the numbers the command prints about the tables found from constructors.
type TableCounts struct {
	// Tables were found; Named were already named by the program; BySlots were tied by slot export; Derived name one
	// class that other tables name too; Conflicting name several; Unattributed name none.
	Tables, Named, BySlots, Derived, Conflicting, Unattributed int
	// WithSize have new-expressions of one size; SizeConflicts of several; WithBase a base table; Contradicted a size
	// smaller than the furthest member their constructors write.
	WithSize, SizeConflicts, WithBase, Contradicted int
}

// CountTables totals the tables.
func (rep *Report) CountTables() TableCounts {
	var n TableCounts
	for _, t := range rep.Tables {
		n.Tables++
		switch {
		case t.Basis == "slot export":
			n.BySlots++
		case t.Class != "":
			n.Named++
		case len(t.Named) > 1:
			n.Conflicting++
		case len(t.Named) == 1:
			n.Derived++
		default:
			n.Unattributed++
		}
		sizes := t.sizes()
		switch {
		case len(sizes) == 1:
			n.WithSize++
			if t.Extent > sizes[0] {
				n.Contradicted++
			}
		case len(sizes) > 1:
			n.SizeConflicts++
		}
		if len(t.Bases) > 0 {
			n.WithBase++
		}
	}
	return n
}

// sizes are the different sizes of the table's new-expressions, in order.
func (t *Table) sizes() []int {
	seen := map[int]bool{}
	var out []int
	for _, e := range t.Sizes {
		if !seen[e.Size] {
			seen[e.Size] = true
			out = append(out, e.Size)
		}
	}
	sort.Ints(out)
	return out
}

// CSVTables writes the tables found from constructors.
func (rep *Report) CSVTables() string {
	var b strings.Builder
	b.WriteString("table,slots,class,basis,named,folded,note,constructors,sizes,size_sites,ctor_extent,bases\n")
	hex := func(v []uint32) string {
		var parts []string
		for _, a := range v {
			parts = append(parts, fmt.Sprintf("0x%08x", a))
		}
		return strings.Join(parts, " ")
	}
	for _, t := range rep.Tables {
		var sizes, sites, bases []string
		for _, s := range t.sizes() {
			sizes = append(sizes, fmt.Sprint(s))
		}
		for _, e := range t.Sizes {
			sites = append(sites, fmt.Sprintf("0x%08x", e.Site))
		}
		for _, x := range t.Bases {
			bases = append(bases, fmt.Sprintf("0x%08x (%s)", x.Addr, x.Basis))
		}
		fmt.Fprintf(&b, "0x%08x,%d,%s,%s,%s,%d,%s,%s,%s,%s,%d,%s\n", t.Addr, len(t.Slots), csvField(t.Class), t.Basis,
			csvField(strings.Join(t.Named, " ")), t.Folded, csvField(t.Note), hex(t.Ctors), strings.Join(sizes, " "),
			strings.Join(sites, " "), t.Extent, csvField(strings.Join(bases, " ")))
	}
	return b.String()
}
