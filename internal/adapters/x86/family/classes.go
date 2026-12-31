package family

import (
	"reddington/internal/adapters/x86/demangle"
	"reddington/internal/adapters/x86/pe"
)

// VTable is one virtual function table of a class.
type VTable struct {
	// Addr is the address of slot 0.
	Addr uint32
	// Offset is the offset of the sub-object this table belongs to: 0 for the primary table, more for the table of a
	// second base in multiple inheritance.
	Offset int
	// Slots are the code addresses of the table's entries, up to the first entry that is not code.
	Slots []uint32
}

// Base is a direct base class.
type Base struct {
	// Name is the qualified name of the base.
	Name string
	// Offset is the base sub-object's offset from the start of the object; meaningless when Virtual.
	Offset int
	// Virtual is true for a virtual base, which sits at an offset only the object's vbtable gives.
	Virtual bool
}

// ClassRecord is a class read from the type records a compiler writes into a program.
type ClassRecord struct {
	// Name is the qualified name and Kind is "class", "struct" or "union".
	Name, Kind string
	// TypeDescriptor is the address of the record that names the class.
	TypeDescriptor uint32
	// VTables are the tables of the class, the primary one first.
	VTables []VTable
	// Bases are the direct bases, in the order the compiler lists them.
	Bases []Base
}

// NewSite is one new-expression: the size passed to operator new and the constructor called on the block it returned.
type NewSite struct {
	// Site is the address of the first instruction of the expression.
	Site uint32
	// Size is the object size in bytes the compiler gave to operator new.
	Size int
	// Ctor is the address of the function called with the new block as its object pointer.
	Ctor uint32
}

// ClassReader is what a family offers the class layout command: how it spells names and where it keeps its type
// records.
// Only the msvc family implements it. Borland writes type descriptors of its own (reddington-x86gate typeinfo decodes
// one), and a Borland reader would implement this interface; none exists yet.
type ClassReader interface {
	// Demangle reads a decorated name of the family.
	Demangle(name string) (demangle.Symbol, error)
	// ClassRecords reads the classes whose type records the program holds; none when it was built without them.
	ClassRecords(img *pe.Image) ([]ClassRecord, error)
	// VTableSlots reads the code addresses of the virtual function table at va.
	VTableSlots(img *pe.Image, va uint32) []uint32
	// OperatorNew finds operator new by the names the program exports and imports.
	OperatorNew(exports []pe.Export, imports map[uint32]string) (direct, slots map[uint32]bool)
	// OperatorNewCandidates counts, for each function called as "push N; call F" with its argument popped at once,
	// how many such calls there are: the most called is likely operator new in a program that names none. It is a
	// lead for the operator, not a result.
	OperatorNewCandidates(img *pe.Image) map[uint32]int
	// NewSites finds the new-expressions of the program that call a constructor on the block.
	NewSites(img *pe.Image, direct, slots map[uint32]bool) ([]NewSite, error)
}
