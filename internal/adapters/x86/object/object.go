// Package object is the object-file model shared by the OMF and COFF readers.
//
// An Object holds what the gate needs from a compiler's output: the segments (or sections) with their bytes, a mask that
// marks every byte the linker will overwrite, and the public symbols that locate each function.
package object

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Segment is one segment (OMF) or section (COFF) of an object file.
type Segment struct {
	// Name is the segment or section name, for example "_TEXT" or ".text".
	Name string
	// Class is the OMF class name (for example "CODE"); it is empty for COFF.
	Class string
	// Code is true when the segment holds instructions.
	Code bool
	// Use32 is true for an OMF segment whose SEGDEF says 32-bit addressing; it is false for COFF.
	Use32 bool
	// Communal is true for a Borland virtual segment, one per COMDEF entry (an inline function or template member).
	// Its Code field says whether the linker places it in a code segment; only those count as functions.
	Communal bool
	// Length is the declared length in bytes. Data can be shorter when the object did not supply every byte.
	Length uint32
	// Data holds the bytes the object supplies.
	Data []byte
	// Mask is parallel to Data. A true entry marks a byte covered by a fixup or relocation, so the linker supplies it.
	Mask []bool
	// Fixups lists every fixup in the segment.
	Fixups []Fixup
	// Lines says which source line the code from an offset on comes from, in the order of the offsets, when the compiler
	// was asked for line numbers.
	Lines []Line
}

// Line is where the code of one source line begins.
type Line struct {
	Offset uint32
	Line   int
}

// Fixup is one place the linker will overwrite: a call target or a data address.
type Fixup struct {
	// Offset is the byte offset of the first overwritten byte, inside the segment (in a Function: inside the function).
	Offset uint32
	// Width is how many bytes are overwritten.
	Width int
	// Relative is true when the value is relative to the end of the field (a call or jump), false for an absolute address.
	Relative bool
	// Symbol is the name of the target when it is an external or named symbol; empty when the target is a segment
	// address inside the object or is not known.
	Symbol string
	// TargetSegment is 1 plus the index in Object.Segments of the module's own segment the fixup points into (a jump table,
	// a constant, a string literal, a static variable); 0 when the target is a named symbol or is not known. The value
	// the compiler left in the bytes is then the offset inside that segment.
	TargetSegment int
	// Group is the name of the segment group the fixup targets, such as DGROUP; empty otherwise.
	Group string
	// Displacement is an explicit displacement the fixup record carries (a 32-bit two's complement number), added to the
	// value in the data bytes.
	Displacement uint32
	// Kind is what the linker writes: an offset (the zero value, and all a 32-bit object has), a segment base, or a
	// segment:offset pointer. A 16-bit object needs the difference: the three are resolved differently.
	Kind FixupKind
}

// FixupKind is what a fixup writes into its bytes.
type FixupKind int

// The kinds of fixup.
const (
	// FixupOffset writes the offset of the target (or, relative, its distance from the end of the field).
	FixupOffset FixupKind = iota
	// FixupSegment writes the segment (or, under Windows, the selector) of the target.
	FixupSegment
	// FixupPointer writes a far pointer: the offset, then the segment.
	FixupPointer
	// FixupLowByte and FixupHighByte write one byte of the target's offset.
	FixupLowByte
	FixupHighByte
)

// Public is a defined symbol that other objects can refer to.
type Public struct {
	// Name is the symbol name exactly as the compiler wrote it (mangled for C++).
	Name string
	// Segment indexes Object.Segments.
	Segment int
	// Offset is the byte offset of the symbol inside its segment.
	Offset uint32
	// Local is true for a file-local symbol (OMF LPUBDEF, COFF static).
	Local bool
	// Untyped is true for a COFF symbol that does not carry the function type, such as a label in hand-written assembler.
	// Readers that find functions by their type skip it; the zero value is a function.
	Untyped bool
}

// Object is a parsed relocatable object file.
type Object struct {
	// Format is "omf" or "coff".
	Format string
	// Segments are the segments in definition order. Borland virtual segments follow the ones the SEGDEF records define.
	Segments []*Segment
	// Publics are the defined symbols.
	Publics []Public
	// Externs are the names the object refers to but does not define.
	Externs []string
	// CompID is the @comp.id the compiler stamped into the object (product id high, build low), or 0 when it stamped none.
	// Microsoft's compilers from Visual C++ 6.0 on write it; the linker copies it into the executable's Rich header.
	CompID uint32
}

// Function is the extent of one function inside an object, with its bytes and fixup mask copied out.
type Function struct {
	// Name is the symbol name.
	Name string
	// Segment indexes Object.Segments.
	Segment int
	// Offset is the start of the function inside its segment.
	Offset uint32
	// Bytes is the function's code, from its symbol to the next symbol (or the end of the segment).
	Bytes []byte
	// Mask is parallel to Bytes; true marks a byte covered by a fixup.
	Mask []bool
	// Fixups lists the fixups that start inside the function and fit in it; Offset is relative to the function start.
	Fixups []Fixup
	// Lines are the segment's lines inside the function; Offset is relative to the function start.
	Lines []Line
}

// Errors returned by Find.
var (
	// ErrNotFound means no function matched the requested name.
	ErrNotFound = errors.New("function not found in object")
	// ErrAmbiguous means more than one function matched the requested name.
	ErrAmbiguous = errors.New("function name is ambiguous in object")
)

// Functions lists every function the object defines: each public symbol in a code segment, running to the next public in
// that segment or to the end of the segment. Two symbols at one offset are aliases and each gets the same extent.
// Borland virtual segments are not listed here; Find considers them separately.
func (o *Object) Functions() ([]Function, error) {
	var out []Function
	for si, seg := range o.Segments {
		if !seg.Code || seg.Communal {
			continue
		}
		var syms []Public
		for _, p := range o.Publics {
			if p.Segment == si {
				syms = append(syms, p)
			}
		}
		sort.SliceStable(syms, func(i, j int) bool { return syms[i].Offset < syms[j].Offset })
		segEnd := seg.Length
		if n := seg.dataLen(); n > segEnd {
			segEnd = n
		}
		for _, p := range syms {
			end := segEnd
			for _, q := range syms {
				if q.Offset > p.Offset {
					end = q.Offset
					break
				}
			}
			f, err := seg.slice(p.Name, si, p.Offset, end)
			if err != nil {
				return nil, err
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// dataLen is the number of bytes the segment supplies, cut to what a 32-bit offset can name.
func (s *Segment) dataLen() uint32 {
	if n := len(s.Data); n < math.MaxUint32 {
		return uint32(n)
	}
	return math.MaxUint32
}

func (s *Segment) slice(name string, si int, off, end uint32) (Function, error) {
	if end < off || uint64(end) > uint64(len(s.Data)) {
		return Function{}, fmt.Errorf("function %q: bytes %#x-%#x are not all present in segment %q (%d bytes supplied)",
			name, off, end, s.Name, len(s.Data))
	}
	var fixups []Fixup
	for _, f := range s.Fixups {
		if f.Offset >= off && int(f.Offset)+f.Width <= int(end) {
			f.Offset -= off
			fixups = append(fixups, f)
		}
	}
	var lines []Line
	for _, l := range s.Lines {
		if l.Offset >= off && l.Offset < end {
			lines = append(lines, Line{l.Offset - off, l.Line})
		}
	}
	return Function{
		Fixups:  fixups,
		Lines:   lines,
		Name:    name,
		Segment: si,
		Offset:  off,
		Bytes:   append([]byte(nil), s.Data[off:end]...),
		Mask:    append([]bool(nil), s.Mask[off:end]...),
	}, nil
}

// Find returns the function called name. An exact symbol name wins. Otherwise name must be a substring of exactly one
// function symbol in a code segment, and failing that of exactly one code-placed Borland virtual segment (communal) name. This lets a
// caller give the declared C++ name and find the mangled symbol, such as "f" for "@f$qp1S".
func (o *Object) Find(name string) (Function, error) {
	if name == "" {
		return Function{}, fmt.Errorf("%w: empty name", ErrNotFound)
	}
	funcs, err := o.Functions()
	if err != nil {
		return Function{}, err
	}
	var communal []Function
	for si, seg := range o.Segments {
		if seg.Communal && seg.Code {
			f, err := seg.slice(seg.Name, si, 0, seg.dataLen())
			if err != nil {
				return Function{}, err
			}
			communal = append(communal, f)
		}
	}
	startups, err := o.Startups()
	if err != nil {
		return Function{}, err
	}
	tiers := [][]Function{pick(funcs, func(n string) bool { return n == name }),
		pick(communal, func(n string) bool { return n == name }),
		pick(startups, func(n string) bool { return n == name }),
		pick(funcs, func(n string) bool { return strings.Contains(n, name) }),
		pick(communal, func(n string) bool { return strings.Contains(n, name) })}
	for _, tier := range tiers {
		switch len(tier) {
		case 0:
			continue
		case 1:
			return tier[0], nil
		default:
			return Function{}, fmt.Errorf("%w: %q matches %s", ErrAmbiguous, name, names(tier))
		}
	}
	if len(funcs) == 0 {
		return Function{}, fmt.Errorf("%w: %q (object defines 0 code functions)", ErrNotFound, name)
	}
	return Function{}, fmt.Errorf("%w: %q (object defines %d code functions: %s)", ErrNotFound, name, len(funcs), names(funcs))
}

// startupSegments are the segments of Borland's start-up and exit records. Each record names a function that the run-time
// library calls before or after the program: the constructors or destructors of a file's static objects.
var startupSegments = []string{"_INIT_", "_EXIT_"}

// Startups lists the functions the start-up and exit records point at. They have no symbol, so each is named after its
// segment, with its number from the second on ("_INIT_", "_INIT_2"). A function runs from its record's offset to the
// next public symbol or record in its code segment, or to the segment's end. Find takes them by exact name only: they are
// not in Functions, so a file that defines one function and a static object still selects that function.
func (o *Object) Startups() ([]Function, error) {
	type start struct {
		name string
		seg  int
		off  uint32
	}
	var starts []start
	for _, kind := range startupSegments {
		n := 0
		for _, seg := range o.Segments {
			if seg.Name != kind {
				continue
			}
			for _, fx := range seg.Fixups {
				if fx.Symbol != "" || fx.Width != 4 || fx.Relative || fx.TargetSegment < 1 || fx.TargetSegment > len(o.Segments) ||
					int(fx.Offset)+4 > len(seg.Data) {
					continue
				}
				code := o.Segments[fx.TargetSegment-1]
				if !code.Code || code.Communal {
					continue
				}
				n++
				name := kind
				if n > 1 {
					name = fmt.Sprintf("%s%d", kind, n)
				}
				off := binary.LittleEndian.Uint32(seg.Data[fx.Offset:]) + fx.Displacement
				starts = append(starts, start{name, fx.TargetSegment - 1, off})
			}
		}
	}
	var out []Function
	for _, s := range starts {
		seg := o.Segments[s.seg]
		end := seg.Length
		if n := seg.dataLen(); n > end {
			end = n
		}
		for _, p := range o.Publics {
			if p.Segment == s.seg && p.Offset > s.off && p.Offset < end {
				end = p.Offset
			}
		}
		for _, t := range starts {
			if t.seg == s.seg && t.off > s.off && t.off < end {
				end = t.off
			}
		}
		f, err := seg.slice(s.name, s.seg, s.off, end)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func pick(in []Function, keep func(string) bool) []Function {
	var out []Function
	for _, f := range in {
		if keep(f.Name) {
			out = append(out, f)
		}
	}
	return out
}

func names(fs []Function) string {
	var parts []string
	for i, f := range fs {
		if i == 5 {
			parts = append(parts, "...")
			break
		}
		parts = append(parts, fmt.Sprintf("%q", f.Name))
	}
	return strings.Join(parts, ", ")
}
