package seedgen

import "golang.org/x/arch/x86/x86asm"

// Extent returns how many bytes of code, read from its start, make up the function: every instruction up to and
// including the first ret that no branch of the function jumps past. code is the bytes of an open function's gap, so it
// may run on into padding and the next function. A ret inside the function (an early return that a jump skips) does not
// end it. ok is false when a branch leaves the gap, when an unconditional jump (a tail jump, or a jump through a table)
// ends the code with no branch target still ahead of it, when no ret ends the function inside code, or when an
// instruction does not decode or is cut off. The gate compares the candidate's own size with the target, so an extent
// that is too long only loses a candidate; one that is too short is what this rule prevents.
func Extent(code []byte) (int, bool) {
	far := 0 // the furthest forward branch target seen, as an offset into code
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || at+inst.Len > len(code) {
			return 0, false
		}
		next := at + inst.Len
		if inst.Op == x86asm.JMP || isConditionalBranch(inst.Op) {
			rel, isRel := inst.Args[0].(x86asm.Rel)
			if isRel {
				target := next + int(rel)
				if target < 0 || target > len(code) {
					return 0, false // the branch leaves the gap
				}
				if target > far {
					far = target
				}
			}
			if inst.Op == x86asm.JMP && far <= next {
				return 0, false // nothing of the function lies after an unconditional jump
			}
		}
		if inst.Op == x86asm.RET && far <= at {
			return next, true
		}
		at = next
	}
	return 0, false
}

// isConditionalBranch reports whether op is a conditional jump or a loop instruction.
func isConditionalBranch(op x86asm.Op) bool {
	switch op {
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JE, x86asm.JNE, x86asm.JG, x86asm.JGE, x86asm.JL,
		x86asm.JLE, x86asm.JO, x86asm.JNO, x86asm.JP, x86asm.JNP, x86asm.JS, x86asm.JNS, x86asm.JCXZ, x86asm.JECXZ,
		x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		return true
	}
	return false
}
