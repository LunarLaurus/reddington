package gate

import (
	"bytes"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

// The fixture is the shape Visual C++ gives a function with an exception frame: the function pushes the address of its
// handler, which sits in the module's .text$x segment after the unwind funclet; the handler loads the address of the
// function's unwind table (in .xdata$x) and jumps to the run-time library's frame handler; the table points back at the
// funclet. Every byte of it has to be checked against the target, and none may be masked.
const (
	ehFunc    = 0x401000 // the function: push offset handler; ret
	ehFunclet = 0x401010 // the unwind funclet: pop ecx; ret; nop; nop
	ehHandler = 0x401014 // mov eax, offset table; jmp ___CxxFrameHandler
	ehTable   = 0x402000 // the table, in the target's data section
	ehLib     = 0x401100 // ___CxxFrameHandler, as the symbol map places it
)

// ehObject is the object the compiler wrote.
func ehObject() *object.Object {
	code := &object.Segment{Name: ".text", Code: true, Length: 6, Data: []byte{0x68, 0, 0, 0, 0, 0xc3},
		Mask:   []bool{false, true, true, true, true, false},
		Fixups: []object.Fixup{{Offset: 1, Width: 4, TargetSegment: 2, Displacement: 4}}}
	x := &object.Segment{Name: ".text$x", Code: true, Length: 14,
		Data:   []byte{0x59, 0xc3, 0x90, 0x90, 0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0},
		Mask:   []bool{false, false, false, false, false, true, true, true, true, false, true, true, true, true},
		Fixups: []object.Fixup{{Offset: 5, Width: 4, TargetSegment: 3}, {Offset: 10, Width: 4, Relative: true, Symbol: "___CxxFrameHandler"}}}
	table := &object.Segment{Name: ".xdata$x", Length: 8, Data: []byte{0x20, 0x05, 0x93, 0x19, 0, 0, 0, 0},
		Mask:   []bool{false, false, false, false, true, true, true, true},
		Fixups: []object.Fixup{{Offset: 4, Width: 4, TargetSegment: 2}}}
	return &object.Object{Format: "coff", Segments: []*object.Segment{code, x, table},
		Publics: []object.Public{{Name: "?f@@YAXXZ", Segment: 0, Offset: 0}}}
}

// ehTarget is the program: the function, then the funclet and the handler, with the table in the data section. Each of
// the pieces can be changed to prove that the gate reads it.
type ehTarget struct {
	pushed       uint32 // the address the function pushes
	funclet      []byte
	movOpcode    byte
	tableAddr    uint32 // the address the handler loads
	jumpTo       uint32 // where the handler jumps
	tableMagic   byte
	tableFunclet uint32 // the address the table holds for the funclet
}

func goodTarget() ehTarget {
	return ehTarget{pushed: ehHandler, funclet: []byte{0x59, 0xc3, 0x90, 0x90}, movOpcode: 0xb8, tableAddr: ehTable,
		jumpTo: ehLib, tableMagic: 0x20, tableFunclet: ehFunclet}
}

// image builds the target program and returns it with the function's bytes.
func (tg ehTarget) image(t *testing.T) (*pe.Image, []byte) {
	t.Helper()
	text := bytes.Repeat([]byte{0xcc}, 0x120)
	copy(text[0:], append(append([]byte{0x68}, le32(tg.pushed)...), 0xc3))
	copy(text[0x10:], tg.funclet)
	rel := tg.jumpTo - (ehHandler + 5 + 5)
	copy(text[0x14:], append(append(append([]byte{tg.movOpcode}, le32(tg.tableAddr)...), 0xe9), le32(rel)...))
	data := append(append([]byte{tg.tableMagic, 0x05, 0x93, 0x19}, le32(tg.tableFunclet)...), make([]byte, 8)...)
	img, err := pe.Parse(x86fixture.PEWithData(0x400000, text, data))
	if err != nil {
		t.Fatal(err)
	}
	fn, err := img.ReadAt(ehFunc, 6)
	if err != nil {
		t.Fatal(err)
	}
	return img, fn
}

func ehCompare(t *testing.T, tg ehTarget, syms map[string]uint32, maxMasked int) Verdict {
	t.Helper()
	img, fn := tg.image(t)
	v, err := compare(ehObject(), Function{Name: "f", Symbol: "?f@@YAXXZ", Address: ehFunc, Size: 6}, img, fn, maxMasked,
		symbolResolver{explicit: syms})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var ehSyms = map[string]uint32{"___CxxFrameHandler": ehLib}

// A handler, its table and the funclet the table names are checked against the target, and every byte of them counts:
// with --max-masked 0 the function is the same only when nothing was left masked.
func TestAnExceptionHandlerInTheCodeSegmentIsCheckedNotMasked(t *testing.T) {
	v := ehCompare(t, goodTarget(), ehSyms, 0)
	if !v.Same || v.Masked != 0 {
		t.Fatalf("verdict = %+v", v)
	}
	if v.DataBytes == 0 {
		t.Errorf("no bytes were counted as checked: %+v", v)
	}
}

func TestAWrongExceptionHandlerIsDifferent(t *testing.T) {
	cases := map[string]func(*ehTarget){
		"the function pushes another address":     func(tg *ehTarget) { tg.pushed = ehFunclet },
		"the handler's first instruction differs": func(tg *ehTarget) { tg.movOpcode = 0xb9 },
		"the handler loads another table":         func(tg *ehTarget) { tg.tableAddr = ehTable + 4 },
		"the handler jumps elsewhere":             func(tg *ehTarget) { tg.jumpTo = ehLib + 0x10 },
		"the table differs":                       func(tg *ehTarget) { tg.tableMagic = 0x21 },
		"the table names another funclet":         func(tg *ehTarget) { tg.tableFunclet = ehFunclet + 2 },
		"the unwind funclet differs":              func(tg *ehTarget) { tg.funclet = []byte{0x58, 0xc3, 0x90, 0x90} },
	}
	for name, change := range cases {
		tg := goodTarget()
		change(&tg)
		// DIFFERENT because a checked byte differs, not because something was left masked.
		if v := ehCompare(t, tg, ehSyms, 0); v.Same || strings.Contains(v.Reason, "masked bytes exceed") {
			t.Errorf("%s: same %v, reason %q", name, v.Same, v.Reason)
		}
	}
}

// The jump to the run-time library's handler is checked only when the symbol map places it. Without that, its four bytes are
// masked and --max-masked 0 refuses the function: the gate does not take them on trust.
func TestTheLibraryHandlerCallStaysMaskedWithoutAPlaceForItsSymbol(t *testing.T) {
	v := ehCompare(t, goodTarget(), nil, 0)
	if v.Same || v.Masked != 4 || !strings.Contains(v.Reason, "masked bytes exceed") {
		t.Fatalf("verdict = %+v", v)
	}
	if v = ehCompare(t, goodTarget(), nil, 4); !v.Same {
		t.Fatalf("with four masked bytes allowed: %+v", v)
	}
}

// A SAME function whose exception code was compared whole, with nothing masked, proves the pieces it holds: the unwind funclet
// the table names and the handler, each from where a reference puts it to where the next one does. A progress count takes them
// from the inline table, so the extents are the ones the references give.
func TestAnExceptionHandlersPiecesAreProvedWhenNothingWasMasked(t *testing.T) {
	v := ehCompare(t, goodTarget(), ehSyms, 0)
	if !v.Same {
		t.Fatalf("verdict = %+v", v)
	}
	want := map[uint32]int{ehFunclet: 4, ehHandler: 10}
	if len(v.Inline) != len(want) {
		t.Fatalf("proofs = %+v, want the funclet and the handler", v.Inline)
	}
	for _, p := range v.Inline {
		if size, ok := want[p.Address]; !ok || p.Size != size || p.Masked != 0 || !strings.HasPrefix(p.Name, ".text$x+") {
			t.Errorf("proof %+v, want sizes %v", p, want)
		}
	}
	// With the library handler's symbol unplaced, four bytes stay masked even when the limit allows them: nothing is proved.
	v = ehCompare(t, goodTarget(), nil, 4)
	if !v.Same || len(v.Inline) != 0 {
		t.Errorf("with masked bytes: same %v, proofs %+v", v.Same, v.Inline)
	}
	// A wrong target proves nothing.
	bad := goodTarget()
	bad.funclet = []byte{0x58, 0xc3, 0x90, 0x90}
	if v = ehCompare(t, bad, ehSyms, 0); v.Same || len(v.Inline) != 0 {
		t.Errorf("a wrong funclet: same %v, proofs %+v", v.Same, v.Inline)
	}
}
