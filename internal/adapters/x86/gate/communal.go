package gate

import (
	"encoding/binary"
	"fmt"

	"reddington/internal/adapters/x86/object"
)

const (
	// maxCommunalBytes is the most bytes of inline code the compiler wrote for the file that one function's check will
	// compare. More is refused, not truncated: a cap that silently cut the comparison short would be a hole.
	maxCommunalBytes = 8192
)

// communalState is what one function's walk through the inline code it uses found.
type communalState struct {
	seen      map[string]bool
	functions int
	bytes     int
	masked    int
	// unresolved and unresolvedIn name the first symbol inside inline code that the gate could not resolve, and the inline
	// function that refers to it, so a masked-bytes verdict says what the symbol map lacks.
	unresolved, unresolvedIn string
	// unplaced describes the first masked fixup inside inline code that has no symbol (one into a segment of the module),
	// for the same reason, when no unresolved symbol is named.
	unplaced string
	// proofs are the inline functions found equal, each once, the callees before the function that calls them.
	proofs []InlineProof
	// placed gives, by 1-based segment index, where a segment of the module sits in the target: the function under test
	// fixes its own code segment (its address minus its offset), so an absolute pointer into that segment from inline code
	// (a type descriptor's destructor address) has one right value.
	placed map[int]uint32
	// moved is the function under test when the comparison follows moved blocks; nil otherwise.
	moved *movedFunction
}

// movedFunction is the function a comparison that follows moved blocks is walking: its 0-based segment, its offset and size
// in that segment, and its name. Its entry is where the target's function starts, but any other place in it has no fixed
// address in the target, so a pointer to one is refused.
type movedFunction struct {
	segment      int
	offset, size uint32
	name         string
}

// inside reports whether offset off of the 0-based segment seg lies in the function, past its entry.
func (mf *movedFunction) inside(seg int, off uint32) bool {
	return mf != nil && seg == mf.segment && off > mf.offset && off-mf.offset < mf.size
}

// symbolInside reports whether a reference to name plus addend lies in the function, past its entry.
func (mf *movedFunction) symbolInside(name string, addend uint32) bool {
	return mf != nil && name != "" && name == mf.name && addend != 0
}

func newCommunalState() *communalState {
	return &communalState{seen: map[string]bool{}, placed: map[int]uint32{}}
}

// place records that the module's segment with 1-based index seg starts at base in the target.
func (st *communalState) place(seg int, base uint32) { st.placed[seg] = base }

// communalSegment returns the Borland virtual segment the object defines under name: the compiler's own inline function (a
// constructor, a destructor, an inline member) or record that the linker places once. nil when the object does not define it,
// which is the case for a function in another module.
func communalSegment(obj *object.Object, name string) *object.Segment {
	for _, seg := range obj.Segments {
		if seg.Communal && seg.Name == name && len(seg.Data) > 0 {
			return seg
		}
	}
	return nil
}

// verifyInline compares the bytes the object supplies for the inline function name with the target at addr, which is where
// the symbol map says the function lives. A call to a function resolved only by its address would pass even when that
// function's own body differs from the original's: the class name the compiler writes into a destructor is one such byte
// sequence. Literal bytes must be equal. A fixup inside it is resolved by the usual rules, and the inline functions it names
// are followed, each once, however deep: the seen set ends cycles and maxCommunalBytes bounds the work, so nothing is cut
// short silently. A fixup that cannot be resolved is counted as masked. It returns
// the description of the first fault, or "". The description names the candidate's own symbol and a position, never the
// target's bytes.
func verifyInline(obj *object.Object, name string, addr uint32, img imageReader, syms symbolResolver,
	st *communalState) string {
	seg := communalSegment(obj, name)
	if seg == nil || st.seen[name] {
		return ""
	}
	st.seen[name] = true
	n := len(seg.Data)
	if st.bytes+n > maxCommunalBytes {
		return fmt.Sprintf("the inline code the compiler wrote for this file is too large to compare (more than %d bytes), "+
			"so it is refused and not truncated", maxCommunalBytes)
	}
	got, err := img.ReadAt(addr, n)
	if err != nil {
		return fmt.Sprintf("the target holds no bytes at 0x%08x for the inline function %s", addr, name)
	}
	for i := range seg.Data {
		if i < len(seg.Mask) && seg.Mask[i] {
			continue
		}
		if seg.Data[i] != got[i] {
			return fmt.Sprintf("the code it uses at 0x%08x (%s) differs from the target at byte %d", addr, name, i)
		}
	}
	st.bytes += n
	st.functions++
	masked := 0
	// The first fault is the verdict. A run that collects suggestions goes on past it: what follows holds names too.
	first := ""
	stop := func(detail string) bool {
		if first == "" {
			first = detail
		}
		return syms.suggest == nil
	}
	for _, fx := range seg.Fixups {
		if fx.Symbol == "" && !fx.Relative && fx.Width == 4 && int(fx.Offset)+4 <= n {
			suggestPlace(obj, fx.TargetSegment-1, binary.LittleEndian.Uint32(seg.Data[fx.Offset:])+fx.Displacement,
				binary.LittleEndian.Uint32(got[fx.Offset:]), syms)
		}
		if base, ok := st.placed[fx.TargetSegment]; ok && fx.Symbol == "" && !fx.Relative && fx.Width == 4 &&
			int(fx.Offset)+4 <= n {
			off := binary.LittleEndian.Uint32(seg.Data[fx.Offset:]) + fx.Displacement
			have := binary.LittleEndian.Uint32(got[fx.Offset:])
			if have != base+off && !mappedPublic(obj, fx.TargetSegment, off, have, syms) {
				if stop(fmt.Sprintf("the code it uses at 0x%08x (%s) points into the module's segment %s at an address that "+
					"differs from the target at byte %d", addr, name, segmentName(obj, fx.TargetSegment), fx.Offset)) {
					return first
				}
			}
			continue
		}
		if fx.Width == 4 && int(fx.Offset)+4 <= n &&
			st.moved.symbolInside(fx.Symbol, binary.LittleEndian.Uint32(seg.Data[fx.Offset:])+fx.Displacement) {
			return fmt.Sprintf("the code it uses at 0x%08x (%s) refers into the function under test, whose blocks lie elsewhere",
				addr, name)
		}
		symAddr, known := syms.resolve(fx.Symbol)
		if fx.Symbol == "" || !known || fx.Width != 4 || int(fx.Offset)+4 > n {
			if fx.Symbol != "" && !known && fx.Width == 4 && int(fx.Offset)+4 <= n {
				syms.suggest.add(fx.Symbol, binary.LittleEndian.Uint32(got[fx.Offset:])-fixupValue(fx, seg.Data, addr, 0))
			}
			st.masked += fx.Width
			masked += fx.Width
			if st.unresolved == "" && fx.Symbol != "" && !known {
				st.unresolved, st.unresolvedIn = fx.Symbol, name
			}
			if st.unplaced == "" && fx.Symbol == "" {
				st.unplaced = fmt.Sprintf("the inline code %s has a fixup at byte %d into the module's segment %s, which the gate "+
					"cannot place", name, fx.Offset, segmentName(obj, fx.TargetSegment))
			}
			continue
		}
		if want := fixupValue(fx, seg.Data, addr, symAddr); binary.LittleEndian.Uint32(got[fx.Offset:]) != want {
			if stop(fmt.Sprintf("the code it uses at 0x%08x (%s) refers to an address that differs from the target at byte %d",
				addr, name, fx.Offset)) {
				return first
			}
		}
		if detail := verifyInline(obj, fx.Symbol, symAddr, img, syms, st); detail != "" && stop(detail) {
			return first
		}
	}
	if first != "" {
		return first
	}
	st.proofs = append(st.proofs, InlineProof{Name: name, Address: addr, Size: n, Masked: masked})
	return ""
}

// mappedPublic reports whether the object has a public at offset off of the code segment with 1-based index seg whose mapped
// address is addr. The object's layout gives off, and it is the target's only when every function before that one is in the
// file; the name says which function is meant.
func mappedPublic(obj *object.Object, seg int, off, addr uint32, syms symbolResolver) bool {
	if seg < 1 || seg > len(obj.Segments) || !obj.Segments[seg-1].Code {
		return false
	}
	for _, p := range obj.Publics {
		if p.Segment == seg-1 && p.Offset == off {
			if address, known := syms.resolve(p.Name); known && address == addr {
				return true
			}
		}
	}
	return false
}

// segmentName is the name of the module's segment with 1-based index idx, or "(none)" when there is no such segment.
func segmentName(obj *object.Object, idx int) string {
	if idx < 1 || idx > len(obj.Segments) {
		return "(none)"
	}
	return obj.Segments[idx-1].Name
}

// unresolvedNote names the first symbol in inline code the symbol map lacks, for the end of a masked-bytes reason; "" when
// there is none.
func (st *communalState) unresolvedNote() string {
	if st.unresolved == "" {
		if st.unplaced != "" {
			return "; " + st.unplaced
		}
		return ""
	}
	return fmt.Sprintf("; the inline code %s refers to %s, which the symbol map does not hold", st.unresolvedIn, st.unresolved)
}

// summary says what a clean walk compared, for the end of a SAME reason.
func (st *communalState) summary() string {
	switch st.functions {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf("; 1 inline function the compiler wrote (%d bytes) equals the target", st.bytes)
	}
	return fmt.Sprintf("; %d inline functions the compiler wrote (%d bytes) equal the target", st.functions, st.bytes)
}
