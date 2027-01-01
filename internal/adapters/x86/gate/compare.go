package gate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"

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
	return compareFunction(obj, f, fn, img, target, maxMasked, syms)
}

// nearTarget is the value of a relative fixup from the function into itself: an assembler leaves one on a forward near
// jump within its own segment. Both ends move together, so the displacement is known whatever address the linker chooses.
func nearTarget(f object.Function, fx object.Fixup) (uint32, bool) {
	at := int(fx.Offset)
	if fx.Symbol != "" || !fx.Relative || fx.Width != 4 || fx.Kind != object.FixupOffset || fx.TargetSegment != f.Segment+1 ||
		at+4 > len(f.Bytes) {
		return 0, false
	}
	// Only a jump: a call may mean another function of the file, which its offset alone does not identify.
	if !followsNearJump(f, at) {
		return 0, false
	}
	to := binary.LittleEndian.Uint32(f.Bytes[at:]) + fx.Displacement
	if to < f.Offset || uint64(to) >= uint64(f.Offset)+uint64(len(f.Bytes)) {
		return 0, false
	}
	return to - (f.Offset + fx.Offset + 4), true
}

// followsNearJump reports whether the four bytes at offset at of f are the displacement of a near jmp or jcc.
func followsNearJump(f object.Function, at int) bool {
	jmp := at >= 1 && f.Bytes[at-1] == 0xE9
	jcc := at >= 2 && f.Bytes[at-2] == 0x0F && f.Bytes[at-1]&0xF0 == 0x80
	return jmp || jcc
}

// moduleTarget is the value of a relative jump from the function to the entry of another routine of the same object, when
// the project's symbol map places that routine as far from this function in the target as the object does. Only the
// displacement is established here. The routine at the destination is not checked by this function, and the project may
// not list it at all.
func moduleTarget(obj *object.Object, f object.Function, fx object.Fixup, fn Function, syms symbolResolver) (uint32, bool) {
	at := int(fx.Offset)
	if fx.Symbol != "" || !fx.Relative || fx.Width != 4 || fx.Kind != object.FixupOffset || fx.TargetSegment != f.Segment+1 ||
		at+4 > len(f.Bytes) {
		return 0, false
	}
	// Only a jump, as for nearTarget: a call's offset does not identify its callee.
	if !followsNearJump(f, at) {
		return 0, false
	}
	to := binary.LittleEndian.Uint32(f.Bytes[at:]) + fx.Displacement
	// The destination must be the entry of a public the project's own symbol map places, at the address the object's layout
	// implies. A name the candidate source spells is not trusted; a jump into the middle of a routine, or to a label the map
	// does not hold, stays with the masked bytes (judging jumps into a routine is follow-up issue 374).
	for i := range obj.Publics {
		p := &obj.Publics[i]
		if p.Segment != f.Segment || p.Offset != to {
			continue
		}
		address, known := syms.explicit[p.Name]
		if !known {
			address, known = syms.explicit[strings.TrimPrefix(p.Name, "_")]
		}
		if known && address-fn.Address == p.Offset-f.Offset {
			return to - (f.Offset + fx.Offset + 4), true
		}
	}
	return 0, false
}

// localCall looks for a direct call without a fixup whose displacement holds the byte at offset i of f: a call to another
// function of the same code segment. The object's layout gives its displacement, and that is the target's only when every
// function between the two is in the file. It returns the offset of the displacement when the object's callee is a public whose
// address the symbol map gives and the target calls exactly that address.
func localCall(obj *object.Object, f object.Function, i int, fn Function, target []byte, syms symbolResolver) (int, bool) {
	for at := i; at > 0 && at > i-4; at-- {
		if at+4 > len(f.Bytes) || at+4 > len(target) || f.Bytes[at-1] != 0xE8 || target[at-1] != 0xE8 ||
			f.Mask[at] || f.Mask[at+1] || f.Mask[at+2] || f.Mask[at+3] || !callStartsAt(f.Bytes, at-1) {
			continue
		}
		to := f.Offset + uint32(at) + 4 + binary.LittleEndian.Uint32(f.Bytes[at:]) //nolint:gosec // G115: at is inside the function
		if to >= f.Offset && uint64(to) < uint64(f.Offset)+uint64(len(f.Bytes)) {
			continue
		}
		for _, p := range obj.Publics {
			if p.Segment != f.Segment || p.Offset != to {
				continue
			}
			address, known := syms.resolve(p.Name)
			if !known && syms.suggest.deriving() {
				//nolint:gosec // G115: at is inside the function
				syms.suggest.add(p.Name, binary.LittleEndian.Uint32(target[at:])+fn.Address+uint32(at)+4)
				return at, true
			}
			//nolint:gosec // G115: at is inside the function
			if known && binary.LittleEndian.Uint32(target[at:]) == address-(fn.Address+uint32(at)+4) {
				return at, true
			}
		}
	}
	return 0, false
}

// callStartsAt reports whether decoding code from its start reaches a five-byte near call at pos. An 0xE8 byte inside
// another instruction's operand is not a call. Code that does not decode up to pos (a table in the middle of the
// function) gives false, which keeps the difference.
func callStartsAt(code []byte, pos int) bool {
	for at := 0; at <= pos; {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 {
			return false
		}
		if at == pos {
			return inst.Op == x86asm.CALL && inst.Len == 5
		}
		at += inst.Len
	}
	return false
}

// compareFunction compares one function of obj with the target's bytes.
func compareFunction(obj *object.Object, f object.Function, fn Function, img imageReader, target []byte, maxMasked int,
	syms symbolResolver) (Verdict, error) {
	// A header may declare that the compiler's symbol holds the file's own unnamed code after the function. The whole extent is
	// then compared, so those bytes are verified against the target and not trusted.
	declared := fn.Size + fn.Behind
	// The extent is extended also when the candidate has another length, so that a near miss is measured against the whole
	// of it and not against a cut target.
	if fn.Behind > 0 {
		extended, rerr := img.ReadAt(fn.Address, declared)
		if rerr != nil {
			return Verdict{}, fmt.Errorf("read the target bytes behind the function: %w", rerr)
		}
		fn.Size, target = declared, extended
	}
	if trimmed, ok := withoutPadding(f, fn.Size); ok {
		f = trimmed
	}
	code, mask := trimPadding(f.Bytes, f.Mask)
	measured := measureWith(code, mask, target, nil, img.Contains, 32, wrongReferences(f, fn.Address, target, syms))
	miss := func(v Verdict) (Verdict, error) {
		measured.floor()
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
		measured.NoRet = 1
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
		near, ok := nearTarget(f, fx)
		if !ok {
			near, ok = moduleTarget(obj, f, fx, fn, syms)
		}
		if ok {
			at := int(fx.Offset)
			for k := 0; k < 4; k++ {
				resolvedByte[at+k] = true
			}
			if found := binary.LittleEndian.Uint32(target[at:]); found != near {
				if fixupFault == "" {
					faultAt, fixupFault = at, fmt.Sprintf("jump at 0x%08x: expected a displacement of %#x, the target has %#x",
						fn.Address+fx.Offset, near, found)
				}
				continue
			}
			selfSegment++
			continue
		}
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
				if !known && fx.Width == 4 && int(fx.Offset)+4 <= len(target) {
					// fixupValue with a symbol at 0 is what the target would hold then; the rest is the symbol.
					syms.suggest.add(fx.Symbol, binary.LittleEndian.Uint32(target[fx.Offset:])-fixupValue(fx, f.Bytes, fn.Address, 0))
				}
				if firstMask == "" {
					firstMask = skippedFixup(obj, fx, fn.Address, known)
				}
				continue
			}
			for k := 0; k < 4; k++ {
				resolvedByte[int(fx.Offset)+k] = true
			}
			if outcome == selfBad {
				measured.Data = 1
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
			// A run that collects suggestions walks on after a fault, which stays the verdict's: later records hold names too.
			if fixupFault == "" || syms.suggest != nil {
				if detail := verifyInline(obj, fx.Symbol, addr, img, syms, inline); detail != "" && fixupFault == "" {
					faultAt, fixupFault = at, detail
					measured.Body = 1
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
			if at, ok := localCall(obj, f, i, fn, target, syms); ok {
				for k := 0; k < 4; k++ {
					resolvedByte[at+k] = true
				}
				selfSegment++
				continue
			}
			pos := i
			return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, FirstDiff: &pos,
				Reason: fmt.Sprintf("byte %d (address 0x%08x) differs", i, fn.Address+uint32(i))})
		}
	}
	if fixupFault != "" {
		if measured.Data+measured.Body == 0 {
			measured.References = max(measured.References, 1)
		}
		return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, FirstDiff: &faultAt, Reason: fixupFault})
	}
	if masked > maxMasked {
		measured.Masked = masked - maxMasked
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

// wrongReferences counts, for the score only, the fixups of an instruction whose symbol is known and whose value the
// program does not hold where the aligned instruction stands. It decides no verdict.
func wrongReferences(f object.Function, address uint32, target []byte, syms symbolResolver) referenceCheck {
	return func(candPos, targetPos, n int) (wrong int) {
		for _, fx := range f.Fixups {
			at := int(fx.Offset)
			if at < candPos || at >= candPos+n || fx.Width != 4 || at+4 > len(f.Bytes) || fx.Symbol == "" {
				continue
			}
			addr, known := syms.resolve(fx.Symbol)
			there := targetPos + at - candPos
			if !known || there+4 > len(target) {
				continue
			}
			// The instruction stands shift bytes later in the program, which moves what a relative field must hold.
			shift := uint32(targetPos - candPos) //nolint:gosec // G115: two positions inside one function
			if binary.LittleEndian.Uint32(target[there:]) != fixupValue(fx, f.Bytes, address+shift, addr) {
				wrong++
			}
		}
		return wrong
	}
}

// trimPadding drops the nop and int3 bytes a compiler puts behind a function, for measuring only. withoutPadding takes
// them off a function whose declared bytes are its end; a near miss ends somewhere else, and its padding would otherwise
// count as a difference in size.
func trimPadding(code []byte, mask []bool) ([]byte, []bool) {
	n := len(code)
	for n > 0 && n <= len(mask) && (code[n-1] == 0x90 || code[n-1] == 0xcc) && !mask[n-1] {
		n--
	}
	return code[:n], mask[:min(n, len(mask))]
}

// withoutPadding cuts the object's function to size when everything after size is alignment padding: the declared bytes
// end in ret, in a tail jump, in a jump back into the function or in a jump table's last entry, and each byte after
// them is nop (0x90) or int3 (0xcc), with no relocation over it. Visual C++ 6.0 pads each function's COMDAT section to
// 16 bytes with nop inside the object, so without this a 4-byte getter is 16 bytes long.
func withoutPadding(f object.Function, size int) (object.Function, bool) {
	if size < 1 || len(f.Bytes) <= size ||
		(!endsInRet(f.Bytes[:size]) && !endsInTailJump(f, size) && !endsInJumpBack(f, size) &&
			!endsInTableEntry(f, size)) {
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

// endsInJumpBack reports whether the first size bytes end in an unconditional jump to a place inside them: a loop whose
// last instruction jumps back to its test, so control never runs into what follows. The bytes are decoded from the
// start, so an eb or e9 byte inside another instruction's operand does not count, and the jump must carry no
// relocation (a relocated e9 is a tail jump, which endsInTailJump decides).
func endsInJumpBack(f object.Function, size int) bool {
	code := f.Bytes[:size]
	pos, last := 0, -1
	var inst x86asm.Inst
	for pos < size {
		decoded, err := x86asm.Decode(code[pos:], 32)
		if err != nil || decoded.Len == 0 {
			return false
		}
		inst, last = decoded, pos
		pos += decoded.Len
	}
	if pos != size || inst.Op != x86asm.JMP {
		return false
	}
	rel, ok := inst.Args[0].(x86asm.Rel)
	if !ok {
		return false
	}
	for i := last; i < size; i++ {
		if f.Mask[i] {
			return false
		}
	}
	target := size + int(rel)
	return target >= 0 && target < size
}

// endsInTableEntry reports whether the first size bytes end in an absolute address into the module's own segments, as
// the last entry of a jump table placed after the function's code does: the code before it left through the table, so
// nothing runs into what follows.
func endsInTableEntry(f object.Function, size int) bool {
	for _, fx := range f.Fixups {
		if int(fx.Offset) == size-4 && fx.Width == 4 && !fx.Relative && fx.TargetSegment != 0 {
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
