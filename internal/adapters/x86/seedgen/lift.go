package seedgen

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/pe"
)

// liftKind names a function only the lifter takes.
const liftKind = "lift"

// calleeBytes bounds how far a callee is read for its return.
const calleeBytes = 4096

type liftImage struct{ img *pe.Image }

func (l liftImage) Data(va uint32) bool {
	_, ok := l.img.DataExtent(va, 1)
	return ok
}

func (l liftImage) Code(va uint32) bool {
	start, end := l.img.CodeRange()
	return va >= start && va < end
}

// CalleePop reads the callee in a straight line to its first return.
func (l liftImage) CalleePop(va uint32) (int, bool) {
	start, end := l.img.CodeRange()
	if va < start || va >= end {
		return 0, false
	}
	code, err := l.img.ReadAt(va, int(min(end-va, calleeBytes)))
	if err != nil {
		return 0, false
	}
	for off := 0; off < len(code); {
		i, err := x86asm.Decode(code[off:], 32)
		if err != nil {
			return 0, false
		}
		if i.Op == x86asm.RET {
			n, _ := i.Args[0].(x86asm.Imm)
			return int(n), true
		}
		off += i.Len
	}
	return 0, false
}

// liftCandidates is every distinct lifted source under every switch set: all sources under the first set, then the next.
func liftCandidates(code []byte, va uint32, img *pe.Image, sets []string, dialect lift.Dialect) []Candidate {
	sources, err := lift.Sources(code, va, liftImage{img}, dialect)
	if err != nil {
		return nil
	}
	var out []Candidate
	for _, flags := range sets {
		for n, s := range sources {
			out = append(out, Candidate{Form: fmt.Sprintf("lifted %d", n), Flags: flags, Render: func(address uint32, size int) string {
				return fmt.Sprintf("// 0x%08x MATCH flags=%s size=%d\n%s", address, flags, size, s.Text)
			}})
		}
	}
	return out
}
