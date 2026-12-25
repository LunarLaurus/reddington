package gate

import (
	"encoding/binary"
	"errors"
	"fmt"

	"reddington/internal/adapters/x86/object"
)

// compare finds the function in obj and compares it with the target's bytes.
// maskedNote names the first masked fixup, for the end of a masked-bytes reason; "" when none was named.
func maskedNote(first string) string {
	if first == "" {
		return ""
	}
	return "; the first masked is " + first
}

// skippedFixup describes a fixup of the function's code that the gate leaves masked.
func skippedFixup(obj *object.Object, fx object.Fixup, base uint32, known bool) string {
	at := base + fx.Offset
	switch {
	case fx.Symbol != "" && !known:
		return fmt.Sprintf("the fixup at address 0x%08x to %q, which the symbol map does not hold", at, fx.Symbol)
	case fx.Symbol != "":
		return fmt.Sprintf("the %d-byte fixup at address 0x%08x to %q", fx.Width, at, fx.Symbol)
	default:
		return fmt.Sprintf("the fixup at address 0x%08x into the module's segment %s", at, segmentName(obj, fx.TargetSegment))
	}
}

func compare(obj *object.Object, fn Function, img imageReader, target []byte, maxMasked int, syms symbolResolver) (Verdict, error) {
	f, err := Select(obj, fn)
	if err != nil {
		if errors.Is(err, object.ErrNotFound) || errors.Is(err, object.ErrAmbiguous) {
			return Verdict{Reason: err.Error()}, nil
		}
		return Verdict{}, &CompileError{Err: err}
	}
	// A header may declare that the compiler's symbol holds the file's own unnamed code after the function. The whole extent is
	// then compared, so those bytes are verified against the target and not trusted.
	declared := fn.Size + fn.Behind
	if fn.Behind > 0 && len(f.Bytes) == declared {
		extended, rerr := img.ReadAt(fn.Address, declared)
		if rerr != nil {
			return Verdict{}, fmt.Errorf("read the target bytes behind the function: %w", rerr)
		}
		fn.Size, target = declared, extended
	}
	if trimmed, ok := withoutPadding(f, fn.Size); ok {
		f = trimmed
	}
	measured := Measure(f.Bytes, f.Mask, target, img.Contains)
	miss := func(v Verdict) (Verdict, error) {
		v.Distance = &measured
		return v, nil
	}
	if len(f.Bytes) != fn.Size {
		note := ""
		if fn.Behind > 0 {
			note = fmt.Sprintf(" (the header declares %d bytes behind the function)", fn.Behind)
		} else if extra := len(f.Bytes) - fn.Size; extra > 0 && extra <= maxBehind {
			// The compiler's symbol also holds the file's own unnamed code (static init and exit) after the last function.
			note = fmt.Sprintf(" (if the %d extra bytes are the file's own static init and exit code, declare behind=%d on the "+
				"header line)", extra, extra)
		}
		return miss(Verdict{Reason: fmt.Sprintf("size differs: the object's function %q is %d bytes, declared %d%s",
			f.Name, len(f.Bytes), declared, note)})
	}
	if fn.Gap > fn.Size && !endsInRet(f.Bytes) && !endsInRetBeforeOwnData(obj, f) {
		// A declared size short of the gap must be the function's real end: a candidate that equals only the first bytes of
		// a longer function stops before its ret.
		return miss(Verdict{Reason: fmt.Sprintf("the function does not end in ret at size %d", fn.Size)})
	}
	// Resolve the fixups whose symbol the map knows: the bytes they cover are checked against the value the linker would
	// write, so a call to the wrong function is a mismatch and not a masked byte.
	resolvedByte := make([]bool, len(f.Bytes))
	resolved := 0
	var fixupFault string
	faultAt := -1
	selfSegment, dataBytes, zeroBytes, tableMasked := 0, 0, 0, 0
	firstMask := ""
	tables := newDataTables()
	inline := tables.inline
	inline.place(f.Segment+1, fn.Address-f.Offset) // the function fixes where its own code segment sits in the target
	for _, fx := range f.Fixups {
		addr, known := syms.resolve(fx.Symbol)
		if fx.Symbol == "" || !known || fx.Width != 4 {
			res := checkSelfSegment(obj, f, fx, fn, img, target, syms, tables)
			dataBytes += res.dataBytes
			zeroBytes += res.zeroBytes
			tableMasked += res.masked
			if firstMask == "" && res.firstMask != "" {
				firstMask = "in a data table: " + res.firstMask
			}
			outcome, detail := res.outcome, res.detail
			if outcome == selfSkip {
				if firstMask == "" {
					firstMask = skippedFixup(obj, fx, fn.Address, known)
				}
				continue
			}
			for k := 0; k < 4; k++ {
				resolvedByte[int(fx.Offset)+k] = true
			}
			if outcome == selfBad {
				if fixupFault == "" {
					faultAt, fixupFault = int(fx.Offset), detail
				}
				continue
			}
			selfSegment++
			continue
		}
		at := int(fx.Offset)
		expected := fixupValue(fx, f.Bytes, fn.Address, addr)
		found := binary.LittleEndian.Uint32(target[at:])
		for k := 0; k < 4; k++ {
			resolvedByte[at+k] = true
		}
		if found != expected && fixupFault == "" {
			faultAt = at
			// Report addresses: for a relative fixup the stored value is a displacement, so convert it back.
			wantAddr, foundAddr := expected, found
			if fx.Relative {
				wantAddr += fn.Address + fx.Offset + 4
				foundAddr += fn.Address + fx.Offset + 4
			}
			fixupFault = fmt.Sprintf("fixup at 0x%08x to %q: expected address 0x%08x, the target calls address 0x%08x",
				fn.Address+fx.Offset, fx.Symbol, wantAddr, foundAddr)
		} else if found == expected {
			resolved++
			// The call went to the right address. When the object itself defines that function (an inline constructor or
			// destructor the compiler wrote), its own bytes are compared with the target's too: they hold, among other things,
			// the class name the compiler writes into a destructor, which an address check cannot see.
			if fixupFault == "" {
				if detail := verifyInline(obj, fx.Symbol, addr, img, syms, inline); detail != "" {
					faultAt, fixupFault = at, detail
				}
			}
		}
	}
	tableMasked += inline.masked
	masked := tableMasked
	for i, b := range f.Bytes {
		if resolvedByte[i] {
			continue
		}
		if f.Mask[i] {
			masked++
			continue
		}
		if b != target[i] {
			pos := i
			return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, FirstDiff: &pos,
				Reason: fmt.Sprintf("byte %d (address 0x%08x) differs", i, fn.Address+uint32(i))})
		}
	}
	if fixupFault != "" {
		return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, FirstDiff: &faultAt, Reason: fixupFault})
	}
	if masked > maxMasked {
		return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked,
			Reason: fmt.Sprintf("%d masked bytes exceed the limit of %d", masked, maxMasked) + maskedNote(firstMask) +
				inline.unresolvedNote()})
	}
	reason := fmt.Sprintf("%d bytes at 0x%08x (resolved %d, masked %d)", fn.Size, fn.Address, resolved, masked)
	if selfSegment > 0 {
		reason += fmt.Sprintf("; resolved %d self-segment references", selfSegment)
	}
	if dataBytes > 0 {
		reason += fmt.Sprintf("; %d data-table bytes checked", dataBytes)
	}
	bases := tables.zeroBases(obj)
	if zeroBytes > 0 {
		// Zeros pin no address: the base is printed, and RunAll checks that the functions of one source agree on it.
		reason += fmt.Sprintf("; %d zero-filled bytes checked (%s)", zeroBytes, describeBases(bases))
	}
	reason += inline.summary()
	if fn.Behind > 0 {
		reason += fmt.Sprintf("; %d bytes behind the function, the file's own unnamed code, equal the target", fn.Behind)
	}
	if fn.Gap > fn.Size {
		reason += fmt.Sprintf("; bytes %d..%d follow the function (not verified)", fn.Size, fn.Gap)
	}
	proofs := inline.proofs
	if masked == 0 {
		// Nothing was left masked, so every byte of the exception code the references reached was compared: its pieces are proved.
		proofs = append(append([]InlineProof(nil), proofs...), tables.exceptionProofs(obj)...)
	}
	return Verdict{Same: true, Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, ZeroBytes: zeroBytes,
		ZeroBases: bases, Masked: masked, Reason: reason,
		Inline: proofs}, nil
}

// fixupValue is the 32-bit value the linker writes for fx when its target is at addr and the function is at address:
// the target plus the addend (the bytes the compiler left plus any displacement), made relative to the end of the field
// for a call or jump.
func fixupValue(fx object.Fixup, code []byte, address, addr uint32) uint32 {
	v := addr + binary.LittleEndian.Uint32(code[fx.Offset:]) + fx.Displacement
	if fx.Relative {
		v -= address + fx.Offset + 4
	}
	return v
}

// withoutPadding cuts the object's function to size when everything after size is alignment padding: the declared bytes
// end in ret or in a tail jump and each byte after them is nop (0x90) or int3 (0xcc), with no relocation over it. Visual
// C++ 6.0 pads each function's COMDAT section to 16 bytes with nop inside the object, so without this a 4-byte getter is
// 16 bytes long.
func withoutPadding(f object.Function, size int) (object.Function, bool) {
	if size < 1 || len(f.Bytes) <= size || (!endsInRet(f.Bytes[:size]) && !endsInTailJump(f, size)) {
		return f, false
	}
	for i := size; i < len(f.Bytes); i++ {
		if (f.Bytes[i] != 0x90 && f.Bytes[i] != 0xcc) || f.Mask[i] {
			return f, false
		}
	}
	f.Bytes, f.Mask = f.Bytes[:size], f.Mask[:size]
	return f, true
}

// endsInTailJump reports whether the first size bytes end in a jump out of the function: jmp rel32 (e9) whose displacement
// is a relocation. The relocation proves that the last four bytes are an operand and that control never runs into what
// follows, so a jump inside the function, or an e9 that is part of another instruction, does not count.
func endsInTailJump(f object.Function, size int) bool {
	if size < 5 || f.Bytes[size-5] != 0xe9 {
		return false
	}
	for _, fx := range f.Fixups {
		if int(fx.Offset) == size-4 && fx.Width == 4 && fx.Relative && fx.TargetSegment == 0 {
			return true
		}
	}
	return false
}

// endsInRet reports whether code ends in a ret instruction: c3, or c2 followed by a 16-bit count. Borland compiles a function
// to a single shared epilogue, so a function that really ends at a declared size ends in a ret there.
func endsInRet(code []byte) bool {
	n := len(code)
	return (n >= 1 && code[n-1] == 0xc3) || (n >= 3 && code[n-3] == 0xc2)
}
