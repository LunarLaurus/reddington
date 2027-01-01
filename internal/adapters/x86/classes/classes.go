// Package classes works out C++ class layouts of a program from its exports, its type records and its code: the
// exported member functions are grouped by class (their decorated names say which), every function is scanned for
// what it reads and writes in its object, and the accesses of a class's functions are merged into one layout. The
// virtual function tables, the sizes the compiler gave to operator new and the bases come from the family's type
// records and from the code that constructs the objects.
//
// Nothing here guesses a class name: a size or a base is attributed to a class only through a name the program holds
// (an exported name, a run-time type record), and the basis of each claim is kept so that the report can say what was
// measured and what was inferred.
package classes

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"reddington/internal/adapters/x86/demangle"
	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/layout"
	"reddington/internal/adapters/x86/pe"
)

// Options say how Build reads the program.
type Options struct {
	// Reader is the compiler family's reader of names and type records.
	Reader family.ClassReader
	// OperatorNew are addresses of operator new the caller knows, for a program that links the run-time library
	// statically and exports no name for it.
	OperatorNew []uint32
	// Extent returns how many bytes of code, read from its start, make up the function; ok is false when it cannot say.
	// When nil, or when it fails, the scan reads the function's window and follows the code from its first instruction.
	Extent func(code []byte) (int, bool)
}

// Method is one function of a class that the program exports.
type Method struct {
	// Address is the function's address; Size is its length in bytes, or 0 when unknown.
	Address uint32
	Size    int
	// Raw is the decorated name and Sym its reading.
	Raw string
	Sym demangle.Symbol
	// Scanned is true when the function is a non-static member called with the object pointer in ecx and was read.
	Scanned bool
	// Skipped says why the scan left part of the function out, or why it was not scanned.
	Skipped string
	// Slot is the virtual function table slot the function fills, or -1.
	Slot int
	// Accesses are what the function does to its object.
	Accesses []layout.Access
}

// SizeEvidence is one size seen at one new-expression.
type SizeEvidence struct {
	// Size is the number the compiler pushed for operator new; Site is where, and Ctor the function called on the
	// block.
	Size       int
	Site, Ctor uint32
	// Basis says how the constructor was tied to the class: "name" (an exported constructor), "vtable store" (it writes
	// the address of a table the program names for the class into the object's first word), "slot export" (it writes a
	// table whose slots name the class, see Table) or "calls" (it calls only functions of this class; an inference,
	// never used as the class's size).
	Basis string
}

// Class is one class of the program.
type Class struct {
	// Name is the qualified name; Kind is "class", "struct" or "union" when a type record says so, else "".
	Name, Kind string
	// Template is true for an instance of a class template, which a header cannot declare.
	Template bool
	// NoHeader says why Headers wrote no header for the class: "a template instance", or that it is nested in another
	// class of the report. It is "" for a class with a header, and is set by Headers.
	NoHeader string
	// Methods are the exported member functions, by address.
	Methods []*Method
	// Layout is the merged layout of the members the functions access.
	Layout layout.Layout
	// Size is the exact size when every new-expression whose constructor is tied to the class by name or by its virtual
	// table agrees on it; 0 otherwise. SizeSource says where it came from.
	Size       int
	SizeSource string
	// Evidence holds every size seen, including those that disagree and those that are only inferred.
	Evidence []SizeEvidence
	// Bases are the direct bases; BasesSource is "rtti", "constructor chain" or "inlined constructor".
	Bases       []family.Base
	BasesSource string
	// VTables are the class's virtual function tables; VTableSource is "rtti", "export" or "slot export".
	VTables      []family.VTable
	VTableSource string
	// Notes are claims the report makes about the class that are not a conflict: what was inferred and how.
	Notes []string
}

// SiteRow is one new-expression and what the report could tie it to: Class and Basis are empty when nothing named the
// class of the constructor.
type SiteRow struct {
	// Site is where the expression starts, Size the number it pushed, Ctor the function called on the block.
	Site         uint32
	Size         int
	Ctor         uint32
	Class, Basis string
}

// Candidate is a function that looks like operator new and was not named.
type Candidate struct {
	Address uint32
	Sites   int
}

// Report is everything Build found.
type Report struct {
	// Classes are sorted by name.
	Classes []*Class
	// Exports counts the exported entries; Decorated those whose name starts with ?; Unparsed the decorated names the
	// demangler refused, UnparsedNames the first of them.
	Exports, Decorated, Unparsed int
	UnparsedNames                []string
	// Scanned counts the member functions scanned.
	Scanned int
	// RTTIClasses counts the classes the type records hold.
	RTTIClasses int
	// OperatorNew are the addresses of operator new used, with the way each was found in OperatorNewSource.
	OperatorNew       []uint32
	OperatorNewSource string
	// NewSites counts the new-expressions with a constructor call; NewCandidates are the likeliest unnamed operator
	// new functions, for the case that none was found.
	NewSites      int
	NewCandidates []Candidate
	// SitesError says why the new-expressions could not be read, so that no size or table in the report came from them.
	SitesError error
	// Sites lists every new-expression with a constructor call, by address, tied to a class or not.
	Sites []SiteRow
	// Tables are the virtual function tables the constructors of the new-expressions and their base constructors
	// store into the object's first word, by address, named or not.
	Tables []*Table
}

// window is how many bytes of a function are read when its end is not known.
const window = 4096

// unknownOffset marks a virtual function table whose sub-object offset the program's names do not give.
const unknownOffset = -1

// primaryTable returns the table at offset 0, the one the object's first word points to, or nil.
func (c *Class) primaryTable() *family.VTable {
	for i := range c.VTables {
		if c.VTables[i].Offset == 0 {
			return &c.VTables[i]
		}
	}
	return nil
}

// Build reads the program's classes.
func Build(img *pe.Image, opts Options) (*Report, error) {
	rep := &Report{}
	exports, err := img.ExportEntries()
	if err != nil {
		return nil, err
	}
	rep.Exports = len(exports)
	byName := map[string]*Class{}
	classOf := func(name string) *Class {
		c := byName[name]
		if c == nil {
			c = &Class{Name: name, Template: strings.Contains(name, "<")}
			byName[name] = c
			rep.Classes = append(rep.Classes, c)
		}
		return c
	}
	var starts []uint32
	for _, e := range exports {
		if e.VA != 0 {
			starts = append(starts, e.VA)
		}
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	byAddr := map[uint32]*Method{}
	methodsAt := map[uint32][]*Method{} // every exported member at an address: a folded body has several
	vtableOf := map[uint32]*Class{}
	kinds := map[string]string{} // class or struct, as the signatures that name a type say
	for _, e := range exports {
		if !strings.HasPrefix(e.Name, "?") || e.VA == 0 {
			continue
		}
		rep.Decorated++
		sym, err := opts.Reader.Demangle(e.Name)
		if err != nil {
			rep.Unparsed++
			if len(rep.UnparsedNames) < 20 {
				rep.UnparsedNames = append(rep.UnparsedNames, err.Error())
			}
			continue
		}
		for _, u := range sym.Uses {
			if u.Kind != "enum" && kinds[u.Name] == "" {
				kinds[u.Name] = u.Kind
			}
		}
		switch {
		case sym.Kind == demangle.KindVFTable:
			c := classOf(sym.Class())
			// ??_7C@@6B@ is the class's own table. ??_7C@@6BBase@@@ is the one it keeps for the sub-object of Base,
			// whose offset only the run-time type record gives: it is not the table at offset 0.
			offset := 0
			if len(sym.Bases) > 0 {
				offset = unknownOffset
			}
			c.VTables = append(c.VTables, family.VTable{Addr: e.VA, Offset: offset,
				Slots: opts.Reader.VTableSlots(img, e.VA)})
			c.VTableSource = "export"
			if offset == 0 {
				vtableOf[e.VA] = c
			}
		case sym.Kind == demangle.KindFunction && sym.IsMember:
			m := &Method{Address: e.VA, Raw: e.Name, Sym: sym, Slot: -1}
			classOf(sym.Class()).Methods = append(classOf(sym.Class()).Methods, m)
			byAddr[e.VA] = m
			methodsAt[e.VA] = append(methodsAt[e.VA], m)
		}
	}
	for _, c := range rep.Classes {
		sort.Slice(c.Methods, func(i, j int) bool { return c.Methods[i].Address < c.Methods[j].Address })
	}
	// Scan every member function that takes the object pointer in ecx.
	for _, c := range rep.Classes {
		for _, m := range c.Methods {
			m.scan(img, starts, opts)
			if m.Scanned {
				rep.Scanned++
			}
		}
	}
	// Type records: names, tables and bases.
	records, err := opts.Reader.ClassRecords(img)
	if err != nil {
		return nil, err
	}
	rep.RTTIClasses = len(records)
	for _, r := range records {
		c := classOf(r.Name)
		c.Kind = r.Kind
		if len(r.VTables) > 0 {
			c.VTables, c.VTableSource = r.VTables, "rtti"
			for _, t := range r.VTables {
				if t.Offset == 0 {
					vtableOf[t.Addr] = c
				}
			}
		}
		if len(r.Bases) > 0 {
			c.Bases, c.BasesSource = r.Bases, "rtti"
		}
		for _, b := range r.Bases {
			classOf(b.Name) // a base with no method of its own still has a class and a header
		}
	}
	trimTables(rep.Classes)
	for _, c := range rep.Classes {
		for _, t := range c.VTables {
			for slot, target := range t.Slots {
				if m := byAddr[target]; m != nil && m.Slot < 0 && t.Offset == 0 {
					m.Slot = slot
				}
			}
		}
	}
	rep.findSizes(img, opts, byAddr, methodsAt, vtableOf, classOf)
	for _, c := range rep.Classes {
		if c.Kind == "" {
			c.Kind = kinds[c.Name] // a signature that names the type says whether it is a class or a struct
		}
		c.merge(byName)
	}
	sort.Slice(rep.Classes, func(i, j int) bool { return rep.Classes[i].Name < rep.Classes[j].Name })
	return rep, nil
}

// trimTables ends each table where the next known table starts: a table with no locator before its neighbour runs into
// it, because the entries of both are code addresses.
func trimTables(classes []*Class) {
	var addrs []uint32
	for _, c := range classes {
		for _, t := range c.VTables {
			addrs = append(addrs, t.Addr)
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	for _, c := range classes {
		for i, t := range c.VTables {
			at := sort.Search(len(addrs), func(k int) bool { return addrs[k] > t.Addr })
			if at < len(addrs) {
				if room := int(addrs[at]-t.Addr) / 4; room < len(t.Slots) {
					c.VTables[i].Slots = t.Slots[:room]
				}
			}
		}
	}
}

// scan reads the function if it is a member called with its object in ecx.
func (m *Method) scan(img *pe.Image, starts []uint32, opts Options) {
	switch {
	case m.Sym.Static:
		m.Skipped = "static member: no object pointer"
		return
	case m.Sym.Convention != "thiscall":
		m.Skipped = "calling convention " + m.Sym.Convention + ": the object pointer is on the stack"
		return
	}
	code, err := functionBytes(img, m.Address, starts)
	if err != nil {
		m.Skipped = err.Error()
		return
	}
	if opts.Extent != nil {
		if n, ok := opts.Extent(code); ok {
			m.Size, code = n, code[:n]
		}
	}
	res := layout.Scan(code, m.Address)
	m.Scanned, m.Skipped, m.Accesses = true, res.Skipped, res.Accesses
}

// functionBytes reads the bytes from va to the next exported address, the end of its section or window bytes, whichever
// is first.
func functionBytes(img *pe.Image, va uint32, starts []uint32) ([]byte, error) {
	n := window
	next := sort.Search(len(starts), func(i int) bool { return starts[i] > va })
	if next < len(starts) && int(starts[next]-va) < n {
		n = int(starts[next] - va)
	}
	for n > 0 {
		if b, err := img.ReadAt(va, n); err == nil {
			return b, nil
		}
		n--
	}
	return nil, fmt.Errorf("no bytes at %#x", va)
}

// findSizes finds the new-expressions and ties each constructor to a class.
func (rep *Report) findSizes(img *pe.Image, opts Options, byAddr map[uint32]*Method, methodsAt map[uint32][]*Method,
	vtableOf map[uint32]*Class, classOf func(string) *Class) {
	exports, _ := img.ExportEntries()
	imports, _ := img.Imports() // a damaged import table leaves the map partial; the classes do not depend on it
	direct, slots := opts.Reader.OperatorNew(exports, imports)
	if direct == nil {
		direct = map[uint32]bool{}
	}
	switch {
	case len(direct)+len(slots) > 0:
		rep.OperatorNewSource = "exported or imported name"
	case len(opts.OperatorNew) > 0:
		rep.OperatorNewSource = "given with --operator-new"
	}
	for _, a := range opts.OperatorNew {
		direct[a] = true
	}
	for a := range direct {
		rep.OperatorNew = append(rep.OperatorNew, a)
	}
	sort.Slice(rep.OperatorNew, func(i, j int) bool { return rep.OperatorNew[i] < rep.OperatorNew[j] })
	if len(direct)+len(slots) == 0 {
		counts := opts.Reader.OperatorNewCandidates(img)
		for a, n := range counts {
			rep.NewCandidates = append(rep.NewCandidates, Candidate{Address: a, Sites: n})
		}
		sort.Slice(rep.NewCandidates, func(i, j int) bool {
			if rep.NewCandidates[i].Sites != rep.NewCandidates[j].Sites {
				return rep.NewCandidates[i].Sites > rep.NewCandidates[j].Sites
			}
			return rep.NewCandidates[i].Address < rep.NewCandidates[j].Address
		})
		if len(rep.NewCandidates) > 3 {
			rep.NewCandidates = rep.NewCandidates[:3]
		}
		return
	}
	sites, err := opts.Reader.NewSites(img, direct, slots)
	if err != nil {
		rep.SitesError = err
		return
	}
	rep.NewSites = len(sites)
	known := map[uint32]*Class{} // constructor address -> class
	for _, m := range byAddr {
		if m.Sym.Ctor {
			known[m.Address] = classOf(m.Sym.Class())
		}
	}
	var starts []uint32
	for _, e := range exports {
		starts = append(starts, e.VA)
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	scanned := map[uint32]layout.Result{}
	scan := func(addr uint32) layout.Result {
		if r, ok := scanned[addr]; ok {
			return r
		}
		var r layout.Result
		if code, err := functionBytes(img, addr, starts); err == nil {
			if opts.Extent != nil {
				if n, ok := opts.Extent(code); ok {
					code = code[:n]
				}
			}
			r = layout.Scan(code, addr)
		}
		scanned[addr] = r
		return r
	}
	basis := map[uint32]string{}
	for a := range known {
		basis[a] = "name"
	}
	// The table each constructor stores, named or found, ties it to the table's class.
	stores := rep.findTables(img, opts, sites, scan, methodsAt, vtableOf, classOf)
	rep.tieByTables(sites, stores, known, basis, vtableOf)
	for _, s := range sites {
		row := SiteRow{Site: s.Site, Size: s.Size, Ctor: s.Ctor}
		if c := known[s.Ctor]; c != nil {
			c.Evidence = append(c.Evidence,
				SizeEvidence{Size: s.Size, Site: s.Site, Ctor: s.Ctor, Basis: basis[s.Ctor]})
			row.Class, row.Basis = c.Name, basis[s.Ctor]
			rep.Sites = append(rep.Sites, row)
			continue
		}
		// Not tied by name: inferred when the constructor calls the functions of one class only.
		owners := map[*Class]bool{}
		for _, target := range scan(s.Ctor).ThisCalls {
			if m := byAddr[target]; m != nil {
				owners[classOf(m.Sym.Class())] = true
			}
		}
		if len(owners) == 1 {
			for c := range owners {
				c.Evidence = append(c.Evidence, SizeEvidence{Size: s.Size, Site: s.Site, Ctor: s.Ctor, Basis: "calls"})
				row.Class, row.Basis = c.Name, "calls"
			}
		}
		rep.Sites = append(rep.Sites, row)
	}
	// A constructor that calls another class's constructor before it stores its own table names a base.
	rep.chainBases(known, stores, vtableOf, scan)
	for _, c := range rep.Classes {
		sort.Slice(c.Evidence, func(i, j int) bool { return c.Evidence[i].Site < c.Evidence[j].Site })
		c.settleSize()
	}
}

// settleSize sets Size when every certain size agrees, and notes the sizes that do not.
func (c *Class) settleSize() {
	seen := map[int]bool{}
	var certain []SizeEvidence
	for _, e := range c.Evidence {
		if e.Basis == "name" || e.Basis == "vtable store" || e.Basis == "slot export" {
			certain = append(certain, e)
			seen[e.Size] = true
		}
	}
	if len(seen) == 1 {
		c.Size = certain[0].Size
		c.SizeSource = fmt.Sprintf("new at %#x, constructor %#x (%s)", certain[0].Site, certain[0].Ctor,
			certain[0].Basis)
	}
	if len(seen) > 1 {
		var sizes []string
		for _, e := range certain {
			sizes = append(sizes, fmt.Sprintf("%d at %#x", e.Size, e.Site))
		}
		c.Notes = append(c.Notes, "several sizes seen: "+strings.Join(sizes, ", "))
	}
	var inferred []string
	for _, e := range c.Evidence {
		if e.Basis == "calls" {
			inferred = append(inferred, fmt.Sprintf("%d at %#x", e.Size, e.Site))
		}
	}
	if len(inferred) > 0 {
		c.Notes = append(c.Notes, "sizes inferred from a constructor that calls only this class's functions "+
			"(a derived class also does): "+strings.Join(inferred, ", "))
	}
}

// merge builds the class's layout from its scanned methods. A method the header cannot declare gives no type: the
// member would be typed with a type the header cannot write.
func (c *Class) merge(byName map[string]*Class) {
	var obs []layout.Observation
	for _, m := range c.Methods {
		if !m.Scanned || len(m.Accesses) == 0 {
			continue
		}
		hint, width := typeHint(m.Sym)
		if declarable(m, byName) != "" {
			hint, width = "", 0
		}
		obs = append(obs, layout.Observation{Function: m.Sym.Name, Property: property(m.Sym), Hint: hint,
			HintWidth: width, Accesses: m.Accesses})
	}
	c.Layout = layout.Merge(obs)
}

// typeHint is the type a getter or setter's own signature gives the member it touches, with its size in bytes: what a
// non-void getter without arguments returns, or what a void function with one argument takes. A type the header cannot
// write as a member (a reference, a function pointer, a class or union by value, a template instance) gives none.
func typeHint(s demangle.Symbol) (string, int) {
	if s.UsesTemplate || s.Ctor || s.Dtor || s.Static || s.Operator {
		return "", 0
	}
	typ := ""
	switch {
	case len(s.Args) == 0 && s.Return != "" && s.Return != "void":
		typ = s.Return
	case len(s.Args) == 1 && s.Return == "void":
		typ = s.Args[0]
	}
	if width := widthOf(typ); width > 0 {
		return typ, width
	}
	return "", 0
}

// widthOf is the size of a member of this type, or 0 when the header cannot declare one or the size is not known.
func widthOf(typ string) int {
	if typ == "" || strings.ContainsAny(typ, "&(") || strings.HasPrefix(typ, "union ") {
		return 0
	}
	if strings.HasSuffix(typ, "*") || strings.HasSuffix(typ, "* const") {
		return 4
	}
	switch typ {
	case "bool", "char", "signed char", "unsigned char":
		return 1
	case "short", "unsigned short", "wchar_t":
		return 2
	case "int", "unsigned int", "long", "unsigned long", "float":
		return 4
	case "double", "__int64", "unsigned __int64":
		return 8
	}
	if strings.HasPrefix(typ, "enum ") {
		return 4
	}
	return 0
}

// property is the member name a getter or setter's own name suggests: GetX and SetX name X, IsX and HasX name IsX and
// HasX. The result is a guess the header marks as one.
func property(s demangle.Symbol) string {
	name := s.Name
	cut := func(prefix string) (string, bool) {
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok || rest == "" || !unicode.IsUpper(rune(rest[0])) || !plainWord.MatchString(name) {
			return "", false
		}
		return rest, true
	}
	switch {
	case len(s.Args) == 0 && s.Return != "void" && s.Return != "":
		if rest, ok := cut("Get"); ok {
			return rest
		}
		if _, ok := cut("Is"); ok {
			return name
		}
		if _, ok := cut("Has"); ok {
			return name
		}
	case len(s.Args) == 1 && s.Return == "void":
		if rest, ok := cut("Set"); ok {
			return rest
		}
	}
	return ""
}
