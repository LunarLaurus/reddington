package draft

import "golang.org/x/arch/x86/x86asm"

// exceptionFrame follows the instructions of a Visual C++ exception frame, which no source writes: the link into the chain
// at fs:0 and out of it again, and the stores of the state, which says what is to be destroyed if an exception passes.
func (l *lifter) exceptionFrame(x *inst) bool {
	if x.Op != x86asm.MOV {
		return false
	}
	if m, ok := x.Args[1].(x86asm.Mem); ok && exceptionChain(m) {
		if r, ok := x.Args[0].(x86asm.Reg); ok {
			if n, _, _, known := register(r); known {
				l.st.regs[n] = cell{v: number(0, 4)}
				if c, ok := l.st.stack[l.st.esp+4]; ok && c.v != nil && c.low == nil && l.st.stack[l.st.esp+4].v.is(-1) {
					l.stateSlot = l.st.esp + 4
				}
				return true
			}
		}
		return false
	}
	m, ok := x.Args[0].(x86asm.Mem)
	if !ok {
		return false
	}
	if exceptionChain(m) {
		return true
	}
	if _, constant := x.Args[1].(x86asm.Imm); !constant || l.stateSlot > 0 || m.Index != 0 {
		return false
	}
	var from *value
	if m.Base == x86asm.ESP {
		return l.st.esp+int(int32(m.Disp)) == l.stateSlot //nolint:gosec // G115: signed
	}
	if m.Base == x86asm.EBP {
		from = l.st.regs[ebp].v
	}
	return from != nil && from.kind == frame && int(from.num)+int(int32(m.Disp)) == l.stateSlot //nolint:gosec // G115: signed
}
