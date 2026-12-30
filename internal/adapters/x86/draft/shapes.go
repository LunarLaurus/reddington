package draft

// Shape is how one function is called, as far as its code and its callees say.
type Shape struct {
	ECX, EDX bool // it reads the register before it writes it
	Pops     int  // bytes its ret takes off the stack; -1 when not known
	Stack    int  // how many stack arguments it reads
}

// Shapes returns the calling shape of every function whose code could be followed, stubs left out.
func (p *Program) Shapes() map[uint32]Shape {
	out := map[uint32]Shape{}
	for a, s := range p.calls {
		if p.flows[a] != nil && !s.stub {
			out[a] = Shape{ECX: s.ecx, EDX: s.edx, Pops: s.pops, Stack: s.stack}
		}
	}
	return out
}

// Prototype names the convention a shape is called by and counts its parameters, an object in ecx included.
// ok is false when the shape does not say.
func (s Shape) Prototype() (convention string, parameters int, ok bool) {
	stack := s.Stack
	if s.Pops > 0 {
		stack = s.Pops / 4
	}
	switch {
	case s.ECX && s.EDX:
		return "__fastcall", 2 + stack, true
	case s.EDX:
		return "", 0, false
	case s.ECX:
		return "__thiscall", 1 + stack, true
	case s.Pops > 0:
		return "__stdcall", stack, true
	case s.Pops == 0:
		return "__cdecl", stack, true
	}
	return "", 0, false
}
