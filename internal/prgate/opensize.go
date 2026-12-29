package prgate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seedgen"
)

// The list gives an open function only the gap to the next function, and its source declares the size. Where the base
// branch holds no scored source to take the size from, the declared one would let a part of the function be scored as
// the whole of it, so it has to be the size the program's bytes show.

// newOpen is a function whose first scored source the pull request brings.
type newOpen struct {
	fn     gate.Function
	source string
}

// program is the part of a parsed target the size is read from.
type program struct {
	read func(address uint32, n int) ([]byte, error)
	// mode is 16 or 32, the width the code is decoded in.
	mode int
}

func openProgram(target string) (program, error) {
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the operator names the target
	if err != nil {
		return program{}, fmt.Errorf("prgate: read the target: %w", err)
	}
	if img, err := pe.Parse(raw); err == nil {
		return program{read: img.ReadAt, mode: 32}, nil
	}
	img, err := ne.Parse(raw)
	if err != nil {
		return program{}, errors.New("prgate: the target is neither a PE nor an NE program, so no open size can be checked")
	}
	return program{read: img.ReadAt, mode: 16}, nil
}

// checkSizes refuses a first source whose declared size is not the one the target shows. A target that cannot be read is
// the operator's fault and an error, so nothing is answered.
func (job *Job) checkSizes(target string) error {
	if len(job.Refusals) > 0 || len(job.newOpen) == 0 {
		return nil
	}
	p, err := openProgram(target)
	if err != nil {
		return err
	}
	for _, n := range job.newOpen {
		var shown int
		if code, err := p.read(n.fn.Address, n.fn.Gap); err == nil {
			shown = shownSize(code, n.fn.Address, p.mode)
		}
		if shown == 0 {
			job.Refusals = append(job.Refusals, fmt.Sprintf(
				"the size of 0x%08x cannot be established from the program's bytes, so its first source waits for the operator",
				n.fn.Address))
			continue
		}
		size, found, err := gate.HeaderSize(job.Head[n.source])
		if err != nil || !found || size != shown {
			job.Refusals = append(job.Refusals, fmt.Sprintf(
				"`%s` must declare size=%d for 0x%08x, the size the program's bytes show", n.source, shown, n.fn.Address))
		}
	}
	return nil
}

// shownSize is the size of the function that fills code, the bytes from its start to the next function: everything but
// the padding behind it. It answers 0 when that cannot be established, which is when what stands before the padding is
// not the end of a function: a return, a jump or, in a 32-bit program, the last entry of a jump table. A 32-bit span in
// which the function visibly ends earlier is not established either.
func shownSize(code []byte, address uint32, mode int) int {
	// Trailing nop and int3 are padding, unless they are the last bytes of an instruction's operand, as in a jump back
	// by 0x34 (eb cc). Zeros are left in place: they end too many operands to be told from padding.
	last := len(code)
	for last > 0 && (code[last-1] == 0x90 || code[last-1] == 0xcc) {
		last--
	}
	if last == 0 {
		return 0
	}
	// A return that no branch jumps past, with more code behind it, shows a second function that the list missed.
	sole := func(size int) int {
		if mode == 32 {
			if first, ok := seedgen.Extent(code); ok && first != size {
				return 0
			}
		}
		return size
	}
	if mode == 32 && last >= 4 {
		if entry := binary.LittleEndian.Uint32(code[last-4:]); entry >= address && int64(entry-address) < int64(last) {
			return sole(last)
		}
	}
	// The instruction that covers the last byte that is not padding ends the function.
	for at := 0; at < last; {
		inst, err := x86asm.Decode(code[at:], mode)
		if err != nil || inst.Len == 0 || at+inst.Len > len(code) {
			return 0
		}
		at += inst.Len
		if at < last {
			continue
		}
		switch inst.Op {
		case x86asm.RET, x86asm.LRET, x86asm.JMP, x86asm.LJMP:
			return sole(at)
		}
	}
	return 0
}
