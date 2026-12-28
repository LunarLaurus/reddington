package gate

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"reddington/internal/adapters/x86/object"
)

// imageReader reads bytes of the target at a virtual address. *pe.Image is one.
type imageReader interface {
	ReadAt(va uint32, n int) ([]byte, error)
	InitialisedData(va uint32, n int) bool
	// DataExtent says whether the n bytes at va are inside one data section in memory, and how many of them, from the
	// first, are file-backed; the rest are the section's zero-filled tail.
	DataExtent(va uint32, n int) (fileBacked int, ok bool)
	// Contains says whether va lies inside one of the image's sections.
	Contains(va uint32) bool
}

// selfOutcome says what the gate could do with a fixup that points into the module's own segments.
type selfOutcome int

const (
	// selfSkip: the gate cannot check it; the bytes stay masked.
	selfSkip selfOutcome = iota
	// selfOK: the reference agrees with the target.
	selfOK
	// selfBad: the reference disagrees with the target; detail says how.
	selfBad
)

// selfResult is what checkSelfSegment found: the outcome, the detail of a failure, the bytes of initialised data it compared
// and the bytes of that data it had to leave masked.
type selfResult struct {
	outcome   selfOutcome
	detail    string
	dataBytes int
	// zeroBytes are bytes the object supplies as zeros that lie in the target's zero-filled tail of a data section.
	zeroBytes int
	masked    int
	firstMask string // what the first masked byte of a data table is; "" when nothing was masked
}

// checkSelfSegment judges a fixup whose target is a segment of the module itself. Three kinds can be checked against the
// target, and nothing else is trusted:
//
//   - a reference into the function's own code segment that lands inside the function (a jump table, a constant that the
//     compiler placed after the ret): the compiler left the offset inside the segment, so the linker would write the
//     function's address plus the distance from the function's start, and the target must hold exactly that;
//   - a reference into a data segment that starts a NUL-terminated string of printable text (a string literal): the target
//     must hold the same bytes at the address the function uses;
//   - any other reference into initialised data the object supplies: the data table rules of checkDataTable.
//
// A reference into the module's exception code (.text$x) is compared with the target too, see checkExceptionCode.
//
// A reference to initialised data that is not a string (an exception table, a table of pointers) is compared by content, see
// checkDataTable. A reference to a data segment that supplies no bytes (the BSS), to other code the symbol map does not place, or of
// another width stays masked. A reference to another function of the same segment is compared with the address the
// symbol map gives it, see checkOtherFunction.
func checkSelfSegment(obj *object.Object, f object.Function, fx object.Fixup, fn Function, img imageReader, target []byte,
	syms symbolResolver, dt *dataTables) selfResult {
	if fx.Symbol != "" || fx.TargetSegment < 1 || fx.TargetSegment > len(obj.Segments) || fx.Width != 4 || fx.Relative {
		return selfResult{}
	}
	seg := obj.Segments[fx.TargetSegment-1]
	stored := binary.LittleEndian.Uint32(f.Bytes[fx.Offset:]) + fx.Displacement // offset inside the target segment
	found := binary.LittleEndian.Uint32(target[fx.Offset:])
	site := fn.Address + fx.Offset

	if fx.TargetSegment-1 != f.Segment && !seg.Code && isExceptionCode(obj.Segments[f.Segment]) {
		// The frame handler itself is under test (a clean-up routine of its parent). Its table is judged as the parent
		// judges it, from the handler: the whole chain is compared, to the same depth.
		return checkExceptionCode(obj, f.Segment, f.Offset, fn.Address, site, img, syms, dt)
	}

	if seg.Code && !seg.Communal {
		if fx.TargetSegment-1 != f.Segment {
			if isExceptionCode(seg) {
				// The function's handler: its bytes, its table and the funclets the table names are compared with the target.
				return checkExceptionCode(obj, fx.TargetSegment-1, stored, found, site, img, syms, dt)
			}
			return selfResult{} // other code of the module: its place in the target is not known here
		}
		rel := int64(stored) - int64(f.Offset)
		if rel < 0 || rel >= int64(len(f.Bytes)) {
			return checkOtherFunction(obj, f.Segment, stored, found, site, syms) // outside the function
		}
		want := fn.Address + uint32(rel) //nolint:gosec // G115: rel is inside the function, which is at most MaxFunctionSize bytes
		if found != want {
			return selfResult{outcome: selfBad, detail: fmt.Sprintf("self-segment reference at 0x%08x: the function refers to its own "+
				"offset %d (address 0x%08x), the target refers to address 0x%08x", site, rel, want, found)}
		}
		return selfResult{outcome: selfOK}
	}

	text, ok := literalAt(seg, stored)
	if !ok {
		// Not a string: initialised data the object supplies, such as an exception table, is compared by content.
		return checkDataTable(obj, fx.TargetSegment-1, stored, found, site, img, syms, dt)
	}
	got, err := img.ReadAt(found, len(text))
	if err != nil {
		return selfResult{outcome: selfBad, detail: fmt.Sprintf("self-segment reference at 0x%08x: the target has no readable string "+
			"at address 0x%08x", site, found)}
	}
	if !bytes.Equal(got, text) {
		return selfResult{outcome: selfBad, detail: fmt.Sprintf("self-segment reference at 0x%08x: the string the function uses "+
			"(%d bytes with its NUL) differs from the target's at address 0x%08x", site, len(text), found)}
	}
	return selfResult{outcome: selfOK}
}

// literalAt returns the NUL-terminated string at offset in a data segment, with its NUL, when it is a string the gate can
// delimit: at least one byte of printable ASCII or tab, newline or return, then the NUL, all of it supplied by the object and
// none of it covered by a fixup.
func literalAt(seg *object.Segment, offset uint32) ([]byte, bool) {
	if seg.Code || uint64(offset) >= uint64(len(seg.Data)) {
		return nil, false
	}
	for i := int(offset); i < len(seg.Data); i++ {
		if seg.Mask[i] {
			return nil, false
		}
		c := seg.Data[i]
		if c == 0 {
			if i == int(offset) {
				return nil, false // the empty string says nothing
			}
			return seg.Data[offset : i+1], true
		}
		if (c < 0x20 || c > 0x7e) && c != '\t' && c != '\n' && c != '\r' {
			return nil, false
		}
	}
	return nil, false // no NUL before the end of what the object supplies
}

// endsInRetBeforeOwnData reports whether the function is code ending in a ret followed by bytes its own code refers to: a
// self-segment reference lands inside the function at a place whose preceding bytes end in a ret. Borland puts the
// double and float constants of a function there, after its ret.
func endsInRetBeforeOwnData(obj *object.Object, f object.Function) bool {
	for _, fx := range f.Fixups {
		if fx.Symbol != "" || fx.TargetSegment < 1 || fx.TargetSegment > len(obj.Segments) || fx.Width != 4 || fx.Relative ||
			fx.TargetSegment-1 != f.Segment || int(fx.Offset)+4 > len(f.Bytes) {
			continue
		}
		stored := binary.LittleEndian.Uint32(f.Bytes[fx.Offset:]) + fx.Displacement
		rel := int64(stored) - int64(f.Offset)
		if rel > 0 && rel < int64(len(f.Bytes)) && endsInRet(trimAlignment(f.Bytes[:rel])) {
			return true
		}
	}
	return false
}

// trimAlignment drops up to three zero bytes from the end of code: the padding the compiler puts between a ret and a
// four-byte aligned constant.
func trimAlignment(code []byte) []byte {
	for pad := 0; pad < 3 && len(code) > 0 && code[len(code)-1] == 0; pad++ {
		code = code[:len(code)-1]
	}
	return code
}

// checkOtherFunction judges a reference to code of the function's own segment that lies outside the function, such as
// the address of another function of the file. It is checked when a public symbol starts exactly there and the symbol
// map places that symbol; any other reference stays masked.
func checkOtherFunction(obj *object.Object, seg int, stored, found, site uint32, syms symbolResolver) selfResult {
	var bad selfResult
	for _, p := range obj.Publics {
		if p.Segment != seg || p.Offset != stored {
			continue
		}
		address, known := syms.resolve(p.Name)
		if !known {
			continue
		}
		if found == address {
			return selfResult{outcome: selfOK}
		}
		if bad.outcome != selfBad {
			bad = selfResult{outcome: selfBad, detail: fmt.Sprintf("self-segment reference at 0x%08x: the function refers to %q "+
				"(address 0x%08x), the target refers to address 0x%08x", site, p.Name, address, found)}
		}
	}
	return bad // selfBad when every placed public at that offset disagrees; masked when none is placed
}
