package draft

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/csrc"
)

// A "new" of a class whose constructor can throw comes out of Visual C++ as a call of operator new, a test, the call of
// the constructor, and an unwind funclet that gives the memory to operator delete. A source that writes those calls one by
// one gets no exception frame, so the draft writes the "new" back.

// deleter is the operator delete that the exception frame of the function at entry gives memory to, and whether it
// removes its argument itself.
func (p *Program) deleter(entry uint32) (address uint32, stdcall, ok bool) {
	handler, at := uint32(0), entry
	for i := 0; i < 6 && handler == 0; i++ {
		x := p.inst(at)
		if x == nil {
			return 0, false, false
		}
		if k, is := x.Args[0].(x86asm.Imm); is && x.Op == x86asm.PUSH && p.code(uint32(k)) { //nolint:gosec // G115: an address
			handler = uint32(k) //nolint:gosec // G115: an address
		}
		at = x.next
	}
	if handler == 0 {
		return 0, false, false
	}
	x := p.inst(handler)
	if x == nil || x.Op != x86asm.MOV {
		return 0, false, false
	}
	info, is := x.Args[1].(x86asm.Imm)
	if !is {
		return 0, false, false
	}
	word := func(a uint32) uint32 {
		b, err := p.img.ReadAt(a, 4)
		if err != nil {
			return 0
		}
		return binary.LittleEndian.Uint32(b)
	}
	table := uint32(info) //nolint:gosec // G115: an address
	states, unwind := word(table+4), word(table+8)
	for i := uint32(0); i < states && i < 64; i++ {
		action := word(unwind + 8*i + 4)
		if action == 0 {
			continue
		}
		load := p.inst(action)
		if load == nil || load.Op != x86asm.MOV {
			continue
		}
		push := p.inst(load.next)
		if push == nil || push.Op != x86asm.PUSH {
			continue
		}
		call := p.inst(push.next)
		if call == nil || call.Op != x86asm.CALL || !call.rel {
			continue
		}
		after := p.inst(call.next)
		return call.to, after == nil || after.Op != x86asm.POP, true
	}
	return 0, false, false
}

// newExpressions returns a copy of a first draft with each such set of calls written as "new", and whether there was one.
func (p *Program) newExpressions(entry uint32, f *csrc.File) (*csrc.File, bool) {
	del, stdcall, ok := p.deleter(entry)
	if !ok {
		return nil, false
	}
	out := f.Clone()
	deleter := fmt.Sprintf("fn_%08x", del)
	found := false
	for i := 0; i < len(out.Func.Body); i++ {
		if oneNew(out, i, deleter, stdcall) {
			found = true
		}
	}
	return out, found
}

func assigned(s *csrc.Stmt) (string, *csrc.Expr) {
	if s.Kind != csrc.Simple || s.E == nil || s.E.Op != csrc.Binary || s.E.Text != "=" || s.E.Kids[0].Op != csrc.Name {
		return "", nil
	}
	return s.E.Kids[0].Text, s.E.Kids[1]
}

// oneNew rewrites the set that starts at statement i: "o = operator_new(n); if (!o) goto Z; r = o->ctor(a); goto E;
// Z: r = 0; E:" is "r = new T(a);".
func oneNew(f *csrc.File, i int, deleter string, stdcall bool) bool {
	body := f.Func.Body
	object, alloc := assigned(body[i])
	if alloc == nil || alloc.Op != csrc.Call || len(alloc.Kids) != 2 || alloc.Kids[0].Op != csrc.Name || alloc.Kids[1].Op != csrc.Number {
		return false
	}
	at := i + 1
	next := func() *csrc.Stmt { // the next statement that is no label
		for at < len(body) && body[at].Kind == csrc.Label {
			at++
		}
		if at >= len(body) {
			return &csrc.Stmt{Kind: csrc.Label}
		}
		at++
		return body[at-1]
	}
	test := next()
	// The new memory is also kept in a local for the unwind funclet: "t = o", and t is read by nothing else.
	spare := ""
	if copied, from := assigned(test); from != nil && from.Op == csrc.Name && from.Text == object && readOnce(body, copied) {
		spare, test = copied, next()
	}
	if test.Kind != csrc.If || len(test.Else) > 0 || len(test.Body) != 1 || test.Body[0].Kind != csrc.Goto ||
		test.E.Op != csrc.Unary || test.E.Text != "!" || test.E.Kids[0].Text != object {
		return false
	}
	result, made := assigned(next())
	if made == nil || made.Op != csrc.Call || made.Kids[0].Op != csrc.Arrow || made.Kids[0].Kids[0].Text != object {
		return false
	}
	leave := next()
	if leave.Kind != csrc.Goto || at >= len(body) || body[at].Kind != csrc.Label || body[at].Label != test.Body[0].Label {
		return false
	}
	to, zero := assigned(next())
	if to != result || zero == nil || zero.Op != csrc.Number || zero.Text != "0" || at >= len(body) ||
		body[at].Kind != csrc.Label || body[at].Label != leave.Label {
		return false
	}
	newName, class := alloc.Kids[0].Text, made.Kids[0].Text
	params, ok := takeMember(f, class)
	if !ok {
		return false
	}
	value := &csrc.Expr{Op: csrc.New, Text: class, Kids: made.Kids[1:]}
	for _, s := range body {
		if s.Kind == csrc.Decl && s.Label == result {
			value = &csrc.Expr{Op: csrc.Cast, Text: s.Type, Kids: []*csrc.Expr{value}}
		}
	}
	out := append(append([]*csrc.Stmt(nil), body[:i]...), &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", csrc.N(result), value)})
	out = append(out, body[at:]...)
	if !strings.Contains(csrc.StmtText(out), object+"-") && !strings.Contains(csrc.StmtText(out), object+")") {
		for k, s := range out {
			if s.Kind == csrc.Decl && s.Label == object {
				out = append(out[:k], out[k+1:]...)
				break
			}
		}
	}
	if spare != "" {
		for k, s := range out {
			if s.Kind == csrc.Decl && s.Label == spare {
				out = append(out[:k], out[k+1:]...)
				break
			}
		}
	}
	f.Func.Body = out
	declare(f, newName, deleter, class, params, alloc.Kids[1].Text, stdcall)
	return true
}

// readOnce reports whether a local is named only by its declaration and by the one assignment to it.
func readOnce(body []*csrc.Stmt, name string) bool {
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	var rest []*csrc.Stmt
	for _, s := range body {
		if s.Kind != csrc.Decl || s.Label != name {
			rest = append(rest, s)
		}
	}
	return len(word.FindAllString(csrc.StmtText(rest), -1)) == 1
}

// takeMember removes the member function from the structure that declares it and returns its parameters.
func takeMember(f *csrc.File, name string) (string, bool) {
	for _, it := range f.Items {
		for i, m := range it.Members {
			head, params, ok := strings.Cut(m.Raw, "(")
			if ok && strings.HasSuffix(head, name) {
				it.Members = append(it.Members[:i:i], it.Members[i+1:]...)
				params = strings.TrimSuffix(params, ")")
				if params == "void" {
					params = ""
				}
				return params, true
			}
		}
	}
	return "", false
}

// declare writes the classes: operator new on a first base, operator delete on a second, and the constructed class.
func declare(f *csrc.File, newName, deleter, class, params, size string, stdcall bool) {
	items := f.Items[:0:0]
	have := false
	for _, it := range f.Items {
		if it.Kind == csrc.Proto && it.V.Name == newName {
			continue
		}
		have = have || it.Kind == csrc.Raw && strings.HasPrefix(it.Text, "struct "+deleter+" ")
		items = append(items, it)
	}
	if !have {
		conv := ""
		if stdcall {
			conv = "__stdcall "
		}
		items = append(items,
			&csrc.Item{Kind: csrc.Raw, Text: "struct " + newName + " { void *operator new(unsigned int); };"},
			&csrc.Item{Kind: csrc.Raw, Text: "struct " + deleter + " : " + newName + " { void " + conv + "operator delete(void *); };"})
	}
	items = append(items,
		&csrc.Item{Kind: csrc.Raw, Text: "// STAND-IN: " + class + ", " + size + " bytes, members and their offsets unknown"},
		&csrc.Item{Kind: csrc.Raw, Text: "struct " + class + " : " + deleter + " { " + class + "(" + params + "); char pad[" + size + "]; };"})
	f.Items = items
}
