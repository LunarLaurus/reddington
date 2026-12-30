package gate

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/object"
)

const (
	// maxDataTable is the most bytes of the target's file one reference may ask the gate to compare with the module's data.
	// More is refused, not truncated: a cap that silently cut the comparison short would be a hole. Bytes in the target's
	// zero-filled tail do not count, because each is only checked to be zero.
	maxDataTable = 4096
	// maxDataDepth is how many levels of pointers back into the same data segment are followed: the table the code loads
	// (level 1) and the data its own pointers lead to (level 2). A pointer at the second level is checked as a value but its
	// target is not walked.
	maxDataDepth = 2
)

// dataTables is the state of the table checks of one function: where each data segment sits in the target, and which of its
// bytes were already accounted for, so two references to the same table are neither compared nor counted twice.
type dataTables struct {
	base map[int]uint32
	seen map[int][]bool
	// zeroFilled marks the segments some of whose bytes lie in the target's zero-filled tail: zeros pin no address, so
	// the base is reported for the regress to check across the functions of one source.
	zeroFilled map[int]bool
	// inline is the walk through the inline code the object defines, shared with the function's own fixups so that a
	// symbol reached both ways is compared and counted once.
	inline *communalState
	// codeEntries are the offsets in the module's exception code that a reference put a piece at: the handler the function
	// pushes and the funclets an unwind table names. They bound the pieces a SAME verdict proves.
	codeEntries map[int]map[uint32]bool
}

func newDataTables() *dataTables {
	return &dataTables{base: map[int]uint32{}, seen: map[int][]bool{}, zeroFilled: map[int]bool{}, inline: newCommunalState(),
		codeEntries: map[int]map[uint32]bool{}}
}

// dataTableState accumulates what one walk found.
type dataTableState struct {
	dataBytes int
	// zeroBytes counts the object's zero bytes that lie in the target's zero-filled tail.
	zeroBytes int
	masked    int
	// firstMask says what the first masked entry is, for the masked-bytes reason; "" when nothing was masked.
	firstMask string
}

// mask counts n masked bytes and keeps the first description.
func (st *dataTableState) mask(n int, what string) {
	st.masked += n
	if st.firstMask == "" {
		st.firstMask = what
	}
}

// checkDataTable compares the initialised data the object supplies from offset to the end of its segment segIdx with the
// target at address, which is where the function's code says the data is. The extent comes from the object alone, never
// from source text.
//
// Literal bytes must be equal. A fixup inside the extent is resolved by the usual rules: a named symbol through the map (or
// the names), and a pointer into the same data segment against the segment's place in the target, which is address minus
// offset. A fixup that cannot be resolved is counted as masked. A pointer into the same segment is followed to its own
// extent, to a depth of maxDataDepth. The target must hold the extent in file-backed bytes of an initialised data section
// that is not code, or in the zero-filled tail of that section, and no more than maxDataTable bytes of the extent may be
// file-backed.
func checkDataTable(obj *object.Object, segIdx int, offset, address, site uint32, img imageReader, syms symbolResolver,
	dt *dataTables) selfResult {
	seg := obj.Segments[segIdx]
	if seg.Code || len(seg.Data) == 0 || uint64(offset) >= uint64(len(seg.Data)) {
		return selfResult{} // the BSS, or an offset past what the object supplies: nothing to compare, stays masked
	}
	var st dataTableState
	bad := walkDataTable(obj, segIdx, offset, address, site, 1, img, syms, dt, &st)
	res := selfResult{outcome: selfOK, dataBytes: st.dataBytes, zeroBytes: st.zeroBytes, masked: st.masked,
		firstMask: st.firstMask}
	if bad != "" {
		res.outcome, res.detail = selfBad, bad
	}
	return res
}

// checkZeroTail checks the bytes from..end of seg, which lie in the target's zero-filled tail when the segment is at
// base: each must be zero in the object and covered by no fixup and no mask, because the program holds zeros there.
func checkZeroTail(seg *object.Segment, from, end int, base uint32, where string) string {
	for _, fx := range seg.Fixups {
		if lo, hi := int(fx.Offset), int(fx.Offset)+max(fx.Width, 1); hi > from && lo < end {
			return fmt.Sprintf("%s: the fixup at address 0x%08x lies in the zero-filled part of the target's section", where,
				base+fx.Offset)
		}
	}
	for p := from; p < end; p++ {
		at := base + uint32(p) //nolint:gosec // G115: p is inside the extent, which DataExtent placed in the image
		if seg.Mask[p] {
			return fmt.Sprintf("%s: the byte at address 0x%08x is filled by the linker, but the target zero-fills it", where, at)
		}
		if seg.Data[p] != 0 {
			return fmt.Sprintf("%s: the object holds 0x%02x at address 0x%08x, but the target zero-fills it", where,
				seg.Data[p], at)
		}
	}
	return ""
}

// zeroBases returns, by segment name, the base the code put each zero-filled segment at.
func (dt *dataTables) zeroBases(obj *object.Object) map[string]uint32 {
	if len(dt.zeroFilled) == 0 {
		return nil
	}
	out := map[string]uint32{}
	for idx := range dt.zeroFilled {
		out[obj.Segments[idx].Name] = dt.base[idx]
	}
	return out
}

// describeBases writes bases as "segment _BSS at 0x..." in name order.
func describeBases(bases map[string]uint32) string {
	names := make([]string, 0, len(bases))
	for n := range bases {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = fmt.Sprintf("segment %s at 0x%08x", n, bases[n])
	}
	return strings.Join(parts, ", ")
}

// walkDataTable is checkDataTable for one extent; it returns the description of the first fault, or "".
func walkDataTable(obj *object.Object, segIdx int, offset, address, site uint32, depth int, img imageReader, syms symbolResolver,
	dt *dataTables, st *dataTableState) string {
	seg := obj.Segments[segIdx]
	end := len(seg.Data)
	extent := end - int(offset)
	where := fmt.Sprintf("data table referenced at 0x%08x", site)
	base := address - offset
	if known, ok := dt.base[segIdx]; ok && known != base {
		return fmt.Sprintf("%s: it puts the data segment at 0x%08x, but an earlier reference put it at 0x%08x", where, base, known)
	}
	dt.base[segIdx] = base
	// fileBacked is how many bytes of the extent the target holds in the file; the rest are the zero-filled tail of the
	// same data section, which the program holds as zeros once loaded, and only zero bytes of the object match them.
	fileBacked, inData := img.DataExtent(address, extent)
	if !inData {
		return fmt.Sprintf("%s: the %d bytes at address 0x%08x are not inside an initialised data section of the target "+
			"(the address is in code, outside the image, or the extent runs past the section)", where, extent, address)
	}
	if fileBacked > maxDataTable {
		return fmt.Sprintf("%s: its extent in the object is %d bytes, %d of them in the target's file, which exceeds the cap of %d bytes",
			where, extent, fileBacked, maxDataTable)
	}
	got := make([]byte, extent)
	if fileBacked > 0 {
		file, err := img.ReadAt(address, fileBacked)
		if err != nil {
			return fmt.Sprintf("%s: the target has no readable bytes at address 0x%08x: %v", where, address, err)
		}
		copy(got, file)
	}
	zeroFrom := int(offset) + fileBacked // the first byte of the segment that lies in the zero-filled tail
	if zeroFrom < end {
		if bad := checkZeroTail(seg, zeroFrom, end, address-offset, where); bad != "" {
			return bad
		}
		dt.zeroFilled[segIdx] = true
	}
	if dt.seen[segIdx] == nil {
		dt.seen[segIdx] = make([]bool, len(seg.Data))
	}
	seen := dt.seen[segIdx]
	fixups := map[int]object.Fixup{}
	for _, fx := range seg.Fixups {
		fixups[int(fx.Offset)] = fx
	}
	// The first fault is the verdict. A run that collects suggestions goes on past it: what follows holds names too.
	first := ""
	stop := func(detail string) bool {
		if first == "" {
			first = detail
		}
		return syms.suggest == nil
	}
	for p := int(offset); p < end; {
		if seen[p] {
			p++
			continue
		}
		at := address + uint32(p-int(offset)) //nolint:gosec // G115: p is inside the extent, which DataExtent placed in the image
		fx, isFixup := fixups[p]
		if p >= zeroFrom {
			seen[p] = true // checkZeroTail found the byte zero, with no fixup and no mask over it
			st.zeroBytes++
			p++
			continue
		}
		if !isFixup {
			seen[p] = true
			switch {
			case seg.Mask[p]:
				// covered by a fixup the gate cannot place: never skipped silently
				st.mask(1, fmt.Sprintf("the byte at address 0x%08x, under a fixup the gate cannot place", at))
			case seg.Data[p] != got[p-int(offset)]:
				if stop(fmt.Sprintf("%s: byte %d of the table (address 0x%08x) differs", where, p-int(offset), at)) {
					return first
				}
			default:
				st.dataBytes++
			}
			p++
			continue
		}
		width := fx.Width
		if width != 4 || p+4 > end {
			for k := 0; k < width && p+k < end; k++ {
				seen[p+k] = true
				st.mask(1, fmt.Sprintf("the %d-byte fixup at address 0x%08x", width, at))
			}
			p += max(width, 1)
			continue
		}
		for k := 0; k < 4; k++ {
			seen[p+k] = true
		}
		stored := binary.LittleEndian.Uint32(seg.Data[p:]) + fx.Displacement
		found := binary.LittleEndian.Uint32(got[p-int(offset):])
		switch {
		case fx.Relative:
			st.mask(4, fmt.Sprintf("the relative fixup at address 0x%08x", at))
		case dt.inline.moved.symbolInside(fx.Symbol, stored) || (fx.Symbol == "" && dt.inline.moved.inside(fx.TargetSegment-1, stored)):
			return fmt.Sprintf("%s: the pointer at address 0x%08x refers into the function under test, whose blocks lie elsewhere",
				where, at)
		case fx.Symbol != "":
			target, known := syms.resolve(fx.Symbol)
			if !known {
				syms.suggest.add(fx.Symbol, found-stored)
				st.mask(4, fmt.Sprintf("the pointer at address 0x%08x to %q, which the symbol map does not hold", at, fx.Symbol))
				break
			}
			if want := target + stored; found != want {
				if stop(fmt.Sprintf("%s: the pointer at address 0x%08x to %q should hold 0x%08x, the target holds 0x%08x",
					where, at, fx.Symbol, want, found)) {
					return first
				}
				break
			}
			st.dataBytes += 4
			// A type descriptor or other record the object defines itself: its bytes are compared too, not only its address.
			if bad := verifyInline(obj, fx.Symbol, target, img, syms, dt.inline); bad != "" && stop(bad) {
				return first
			}
		case fx.TargetSegment-1 == segIdx:
			want := base + stored
			if found != want {
				if stop(fmt.Sprintf("%s: the pointer at address 0x%08x into the same data should hold 0x%08x, the target holds 0x%08x",
					where, at, want, found)) {
					return first
				}
				break
			}
			st.dataBytes += 4
			if depth < maxDataDepth && uint64(stored) < uint64(len(seg.Data)) {
				if bad := walkDataTable(obj, segIdx, stored, want, site, depth+1, img, syms, dt, st); bad != "" && stop(bad) {
					return first
				}
			}
		case fx.TargetSegment >= 1 && fx.TargetSegment <= len(obj.Segments) && isExceptionCode(obj.Segments[fx.TargetSegment-1]):
			// An unwind table names the funclets of the function's exception code: they are compared with the target too.
			st.dataBytes += 4
			if bad := walkExceptionCode(obj, fx.TargetSegment-1, stored, found, at, maxCodeDepth, img, syms, dt, st); bad != "" && stop(bad) {
				return first
			}
		default:
			name, placed, ok := namedPlace(obj, fx.TargetSegment-1, stored, syms)
			suggestPlace(obj, fx.TargetSegment-1, stored, found, syms)
			if !ok {
				if lacking, any := nearestPublic(obj, fx.TargetSegment-1, stored); any {
					st.mask(4, fmt.Sprintf("the pointer at address 0x%08x into the module's segment %s, at %q, which the symbol map does not hold",
						at, segmentName(obj, fx.TargetSegment), lacking))
				} else {
					st.mask(4, fmt.Sprintf("the pointer at address 0x%08x into another segment of the module", at))
				}
				break
			}
			if found != placed {
				if stop(fmt.Sprintf("%s: the pointer at address 0x%08x into the module's %q should hold 0x%08x, the target holds 0x%08x",
					where, at, name, placed, found)) {
					return first
				}
				break
			}
			st.dataBytes += 4
		}
		p += 4
	}
	return first
}

// suggestPlace gives the collector the names a pointer into the module's segment seg stands for, when the symbol map does
// not place them: the pointer is to offset off and the target holds found there. In code it is the public that starts at or
// before off, such as the method a virtual table names or the function that holds a catch handler; in data every public at
// off itself. It resolves nothing.
func suggestPlace(obj *object.Object, seg int, off, found uint32, syms symbolResolver) {
	if syms.suggest == nil || seg < 0 || seg >= len(obj.Segments) {
		return
	}
	code := obj.Segments[seg].Code
	var nearest *object.Public
	for i := range obj.Publics {
		p := &obj.Publics[i]
		switch {
		case p.Segment != seg || p.Offset > off:
		case code:
			if nearest == nil || p.Offset > nearest.Offset {
				nearest = p
			}
		case p.Offset == off:
			if _, known := syms.resolve(p.Name); !known {
				syms.suggest.add(p.Name, found)
			}
		}
	}
	if nearest != nil {
		// A symbol file holds this name even when it spells its own address.
		if _, known := syms.resolve(nearest.Name); !known || syms.suggest.deriving() {
			syms.suggest.add(nearest.Name, found-(off-nearest.Offset))
		}
	}
}

// namedPlace places offset off of the module's segment seg by the public symbol that starts at or before it, the nearest
// one, when the symbol map places that symbol: a file's static object (_g_004a2558 at _BSS:0) is where its name says, and
// a pointer to it, or into it, must hold that address plus the distance. A symbol the map cannot place gives false, and
// the pointer stays masked.
func namedPlace(obj *object.Object, seg int, off uint32, syms symbolResolver) (string, uint32, bool) {
	best := -1
	for i, p := range obj.Publics {
		if p.Segment == seg && p.Offset <= off && (best < 0 || p.Offset > obj.Publics[best].Offset) {
			best = i
		}
	}
	if best < 0 {
		return "", 0, false
	}
	p := obj.Publics[best]
	addr, ok := syms.resolve(p.Name)
	if !ok {
		return "", 0, false
	}
	return p.Name, addr + (off - p.Offset), true
}

// nearestPublic is the name of the public symbol of segment seg that starts at or before offset off, the one namedPlace would
// place: when the symbol map does not hold it, it is the name to add.
func nearestPublic(obj *object.Object, seg int, off uint32) (string, bool) {
	best := -1
	for i, p := range obj.Publics {
		if p.Segment == seg && p.Offset <= off && (best < 0 || p.Offset > obj.Publics[best].Offset) {
			best = i
		}
	}
	if best < 0 {
		return "", false
	}
	return obj.Publics[best].Name, true
}
