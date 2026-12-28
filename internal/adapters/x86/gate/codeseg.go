package gate

import (
	"encoding/binary"
	"fmt"
	"sort"

	"reddington/internal/adapters/x86/object"
)

const (
	// maxCodeFragment is the most bytes of the module's exception code one reference may ask the gate to compare. A larger
	// extent is refused, not truncated.
	maxCodeFragment = 256
	// maxCodeDepth is how many levels of references between the module's exception code and its tables are followed: the
	// function's handler (level 1), the table the handler loads (2) and the unwind funclets that table names (3).
	maxCodeDepth = 3
	// exceptionCodeSegment is the section Visual C++ puts a function's exception code in: its unwind funclets, then the
	// handler that loads the function's unwind table and jumps to the run-time library.
	exceptionCodeSegment = ".text$x"
)

// isExceptionCode reports whether seg is the module's exception code.
func isExceptionCode(seg *object.Segment) bool {
	return seg.Code && !seg.Communal && seg.Name == exceptionCodeSegment
}

// checkExceptionCode compares the module's exception code from offset to the end of its segment segIdx with the target at
// address, which is where the function says its handler is. Nothing is trusted: the bytes must equal the target's, a
// call or jump to a symbol the map places must land on it, a pointer to the module's data is compared by content
// (checkDataTable), and a pointer back into the exception code is followed. A byte under a fixup that cannot be resolved is
// counted as masked, so a run that allows no masked bytes refuses the function.
//
// The extent is the rest of the segment: the object lays the unwind funclets before the handler and the linker keeps them in
// that order, so the bytes after the handler are the funclets' own and are checked from the same base.
func checkExceptionCode(obj *object.Object, segIdx int, offset, address, site uint32, img imageReader, syms symbolResolver,
	dt *dataTables) selfResult {
	var st dataTableState
	bad := walkExceptionCode(obj, segIdx, offset, address, site, 1, img, syms, dt, &st)
	res := selfResult{outcome: selfOK, dataBytes: st.dataBytes, zeroBytes: st.zeroBytes, masked: st.masked, firstMask: st.firstMask}
	if bad != "" {
		res.outcome, res.detail = selfBad, bad
	}
	return res
}

// walkExceptionCode is checkExceptionCode for one extent; it returns the description of the first fault, or "".
func walkExceptionCode(obj *object.Object, segIdx int, offset, address, site uint32, depth int, img imageReader,
	syms symbolResolver, dt *dataTables, st *dataTableState) string {
	seg := obj.Segments[segIdx]
	where := fmt.Sprintf("exception code referenced at 0x%08x", site)
	if uint64(offset) >= uint64(len(seg.Data)) {
		return fmt.Sprintf("%s: the offset %d is past the %d bytes the object supplies", where, offset, len(seg.Data))
	}
	end := len(seg.Data)
	extent := end - int(offset)
	if extent > maxCodeFragment {
		return fmt.Sprintf("%s: its extent in the object is %d bytes, which exceeds the cap of %d bytes", where, extent, maxCodeFragment)
	}
	base := address - offset
	if known, ok := dt.base[segIdx]; ok && known != base {
		return fmt.Sprintf("%s: it puts the segment at 0x%08x, but an earlier reference put it at 0x%08x", where, base, known)
	}
	dt.base[segIdx] = base
	if dt.codeEntries[segIdx] == nil {
		dt.codeEntries[segIdx] = map[uint32]bool{}
	}
	dt.codeEntries[segIdx][offset] = true
	if !img.Contains(address) {
		return fmt.Sprintf("%s: address 0x%08x is not inside the target", where, address)
	}
	got, err := img.ReadAt(address, extent)
	if err != nil {
		return fmt.Sprintf("%s: the target has no readable bytes at address 0x%08x: %v", where, address, err)
	}
	if dt.seen[segIdx] == nil {
		dt.seen[segIdx] = make([]bool, len(seg.Data))
	}
	seen := dt.seen[segIdx]
	fixups := map[int]object.Fixup{}
	for _, fx := range seg.Fixups {
		fixups[int(fx.Offset)] = fx
	}
	for p := int(offset); p < end; {
		if seen[p] {
			p++
			continue
		}
		at := address + uint32(p-int(offset)) //nolint:gosec // G115: p is inside the extent, which is at most maxCodeFragment bytes
		fx, isFixup := fixups[p]
		if !isFixup {
			seen[p] = true
			switch {
			case seg.Mask[p]:
				st.mask(1, fmt.Sprintf("the byte at address 0x%08x, under a fixup the gate cannot place", at))
			case seg.Data[p] != got[p-int(offset)]:
				return fmt.Sprintf("%s: byte %d of the exception code (address 0x%08x) differs", where, p-int(offset), at)
			default:
				st.dataBytes++
			}
			p++
			continue
		}
		if fx.Width != 4 || p+4 > end {
			for k := 0; k < fx.Width && p+k < end; k++ {
				seen[p+k] = true
				st.mask(1, fmt.Sprintf("the %d-byte fixup at address 0x%08x", fx.Width, at))
			}
			p += max(fx.Width, 1)
			continue
		}
		for k := 0; k < 4; k++ {
			seen[p+k] = true
		}
		stored := binary.LittleEndian.Uint32(seg.Data[p:]) + fx.Displacement
		found := binary.LittleEndian.Uint32(got[p-int(offset):])
		if bad := checkCodeFixup(obj, segIdx, fx, stored, found, at, base, where, depth, img, syms, dt, st); bad != "" {
			return bad
		}
		p += 4
	}
	return ""
}

// checkCodeFixup judges one 4-byte fixup inside the exception code. stored is the value the compiler left plus the
// displacement, found is what the target holds, at is the fixup's address in the target and base is where the segment sits.
func checkCodeFixup(obj *object.Object, segIdx int, fx object.Fixup, stored, found, at, base uint32, where string, depth int,
	img imageReader, syms symbolResolver, dt *dataTables, st *dataTableState) string {
	switch {
	case dt.inline.moved.symbolInside(fx.Symbol, stored):
		return fmt.Sprintf("%s: the fixup at address 0x%08x refers into the function under test, whose blocks lie elsewhere",
			where, at)
	case fx.Symbol != "":
		target, known := syms.resolve(fx.Symbol)
		if !known {
			implied := found - stored
			if fx.Relative {
				implied += at + 4
			}
			syms.suggest.add(fx.Symbol, implied)
			st.mask(4, fmt.Sprintf("the fixup at address 0x%08x to %q, which the symbol map does not hold", at, fx.Symbol))
			return ""
		}
		want := target + stored
		if fx.Relative {
			want -= at + 4
		}
		if found != want {
			return fmt.Sprintf("%s: the fixup at address 0x%08x to %q holds 0x%08x, the linker would write 0x%08x", where, at,
				fx.Symbol, found, want)
		}
		st.dataBytes += 4
	case fx.Relative || fx.TargetSegment < 1 || fx.TargetSegment > len(obj.Segments):
		st.mask(4, fmt.Sprintf("the fixup at address 0x%08x, which the gate cannot place", at))
	case fx.TargetSegment-1 == segIdx:
		if want := base + stored; found != want {
			return fmt.Sprintf("%s: the pointer at address 0x%08x into the same code should hold 0x%08x, the target holds 0x%08x",
				where, at, want, found)
		}
		st.dataBytes += 4
	case isExceptionCode(obj.Segments[fx.TargetSegment-1]):
		if depth >= maxCodeDepth {
			st.mask(4, fmt.Sprintf("the pointer at address 0x%08x into exception code, past the depth the gate follows", at))
			return ""
		}
		st.dataBytes += 4
		return walkExceptionCode(obj, fx.TargetSegment-1, stored, found, at, depth+1, img, syms, dt, st)
	case !obj.Segments[fx.TargetSegment-1].Code:
		if depth >= maxCodeDepth {
			st.mask(4, fmt.Sprintf("the pointer at address 0x%08x to data, past the depth the gate follows", at))
			return ""
		}
		st.dataBytes += 4
		return walkExceptionData(obj, fx.TargetSegment-1, stored, found, at, depth+1, img, syms, dt, st)
	default:
		st.mask(4, fmt.Sprintf("the pointer at address 0x%08x into other code of the module", at))
	}
	return ""
}

// walkExceptionData compares the module's data from offset to the end of its segment, which the exception code points at,
// with the target at address: the data-table rules, with a pointer back into the exception code followed.
func walkExceptionData(obj *object.Object, segIdx int, offset, address, site uint32, depth int, img imageReader,
	syms symbolResolver, dt *dataTables, st *dataTableState) string {
	return walkDataTable(obj, segIdx, offset, address, site, 1, img, syms, dt, st)
}

// exceptionProofs returns the pieces of the module's exception code that the comparison covered, one for each place a reference
// put a piece at, from there to the next such place or the end of the segment, at the addresses the references fixed. It is
// only called for a function the gate found SAME with nothing masked, so every byte of every piece was compared.
func (dt *dataTables) exceptionProofs(obj *object.Object) []InlineProof {
	var out []InlineProof
	segs := make([]int, 0, len(dt.codeEntries))
	for seg := range dt.codeEntries {
		segs = append(segs, seg)
	}
	sort.Ints(segs)
	for _, seg := range segs {
		offsets := make([]uint32, 0, len(dt.codeEntries[seg]))
		for off := range dt.codeEntries[seg] {
			offsets = append(offsets, off)
		}
		sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
		end := uint32(len(obj.Segments[seg].Data)) //nolint:gosec // G115: a segment the gate compared is at most maxCodeFragment bytes
		for i, off := range offsets {
			next := end
			if i+1 < len(offsets) {
				next = offsets[i+1]
			}
			out = append(out, InlineProof{Name: fmt.Sprintf("%s+%d", obj.Segments[seg].Name, off), Address: dt.base[seg] + off,
				Size: int(next - off)})
		}
	}
	return out
}
