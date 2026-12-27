package gate

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

// getter is a 4-byte field getter, mov al,[ecx+8]; ret, as Visual C++ compiles one.
var getter = []byte{0x8a, 0x41, 0x08, 0xc3}

func padded(code []byte, pad byte, n int) []byte {
	out := append([]byte(nil), code...)
	for i := 0; i < n; i++ {
		out = append(out, pad)
	}
	return out
}

func coffCheck(t *testing.T, objCode []byte, size int) Verdict {
	t.Helper()
	cfg := workspace(t, padded(getter, 0xcc, 12), "bool f();")
	cfg.ObjFormat = "coff"
	cfg.Function.Flags = "/O2"
	cfg.Function.Size = size
	v, err := Check(context.Background(), cfg, &stubRunner{object: x86fixture.COFF([]x86fixture.Func{{Name: "?f@@YA_NXZ", Code: objCode}})})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPaddingAfterTheLastRetIsNotPartOfTheFunction(t *testing.T) {
	// Visual C++ 6.0 pads each COMDAT function to 16 bytes with nop inside the object; int3 padding is trimmed the same way.
	for _, pad := range []byte{0x90, 0xcc} {
		if v := coffCheck(t, padded(getter, pad, 12), len(getter)); !v.Same {
			t.Errorf("padding %#x: verdict %+v", pad, v)
		}
	}
}

func TestPaddingIsTrimmedOnlyAfterARet(t *testing.T) {
	// The declared size cuts the function before its end: what follows is code, not padding.
	noRet := []byte{0x8a, 0x41, 0x08, 0x90, 0x90, 0xc3, 0x90, 0x90}
	if v := coffCheck(t, noRet, 3); v.Same || !strings.Contains(v.Reason, "size differs") {
		t.Errorf("a cut before the ret: verdict %+v", v)
	}
}

func TestBytesOtherThanPaddingAfterTheRetStillDiffer(t *testing.T) {
	more := append(padded(getter, 0x90, 4), 0x33, 0xc0, 0xc3)
	if v := coffCheck(t, more, len(getter)); v.Same || !strings.Contains(v.Reason, "size differs") {
		t.Errorf("code after the padding: verdict %+v", v)
	}
}

// tailCall is pop esi; jmp f and three bytes of padding, with the relocation Visual C++ puts on the jump.
func tailCall(edit func(*object.Function)) object.Function {
	f := object.Function{
		Bytes:  []byte{0x5e, 0xe9, 0, 0, 0, 0, 0x90, 0x90, 0x90},
		Mask:   []bool{false, false, true, true, true, true, false, false, false},
		Fixups: []object.Fixup{{Offset: 2, Width: 4, Relative: true, Symbol: "?g@@YIXXZ"}},
	}
	if edit != nil {
		edit(&f)
	}
	return f
}

// loopBack is xor eax,eax; inc eax; jmp back to the inc (eb fd), and three bytes of padding: a function whose last
// instruction jumps back into itself, so control never runs into what follows.
func loopBack(edit func(*object.Function)) object.Function {
	f := object.Function{
		Bytes: []byte{0x33, 0xc0, 0x40, 0xeb, 0xfd, 0x90, 0x90, 0xcc},
		Mask:  make([]bool, 8),
	}
	if edit != nil {
		edit(&f)
	}
	return f
}

func TestPaddingAfterAJumpBackIntoTheFunctionIsNotPartOfIt(t *testing.T) {
	if f, ok := withoutPadding(loopBack(nil), 5); !ok || len(f.Bytes) != 5 || len(f.Mask) != 5 {
		t.Errorf("trimmed %v to %d bytes, want 5", ok, len(f.Bytes))
	}
	nearBack := func(f *object.Function) { // the same loop with jmp rel32: e9 fa ff ff ff, back to the inc
		f.Bytes = []byte{0x33, 0xc0, 0x40, 0xe9, 0xfa, 0xff, 0xff, 0xff, 0x90, 0x90}
		f.Mask = make([]bool, len(f.Bytes))
	}
	if f, ok := withoutPadding(loopBack(nearBack), 8); !ok || len(f.Bytes) != 8 {
		t.Errorf("near jump back: trimmed %v to %d bytes, want 8", ok, len(f.Bytes))
	}
	for name, edit := range map[string]func(*object.Function){
		"the jump leaves the function":    func(f *object.Function) { f.Bytes[4] = 0x05 },
		"the jump is conditional":         func(f *object.Function) { f.Bytes[3] = 0x7c },
		"a relocation covers the jump":    func(f *object.Function) { f.Mask[4] = true },
		"code follows the jump":           func(f *object.Function) { f.Bytes[6] = 0x40 },
		"a relocation covers the padding": func(f *object.Function) { f.Mask[7] = true },
		"eb fd is the end of a mov operand": func(f *object.Function) { // mov eax,0xfdeb0000
			f.Bytes = []byte{0xb8, 0x00, 0x00, 0xeb, 0xfd, 0x90, 0x90, 0x90}
		},
	} {
		if _, ok := withoutPadding(loopBack(edit), 5); ok {
			t.Errorf("trimmed although %s", name)
		}
	}
}

// switchTable is jmp [eax*4+table] and a two-entry jump table after it, each entry an absolute address into the
// function's own segment, then two bytes of padding.
func switchTable(edit func(*object.Function)) object.Function {
	f := object.Function{
		Bytes: []byte{0xff, 0x24, 0x85, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 0x90},
		Mask:  make([]bool, 17),
		Fixups: []object.Fixup{
			{Offset: 3, Width: 4, TargetSegment: 1},
			{Offset: 7, Width: 4, TargetSegment: 1},
			{Offset: 11, Width: 4, TargetSegment: 1},
		},
	}
	for _, fx := range f.Fixups {
		for i := 0; i < fx.Width; i++ {
			f.Mask[int(fx.Offset)+i] = true
		}
	}
	if edit != nil {
		edit(&f)
	}
	return f
}

func TestPaddingAfterAJumpTableIsNotPartOfTheFunction(t *testing.T) {
	if f, ok := withoutPadding(switchTable(nil), 15); !ok || len(f.Bytes) != 15 {
		t.Errorf("trimmed %v to %d bytes, want 15", ok, len(f.Bytes))
	}
	for name, edit := range map[string]func(*object.Function){
		"the last entry is relative":          func(f *object.Function) { f.Fixups[2].Relative = true },
		"the last entry names another module": func(f *object.Function) { f.Fixups[2].TargetSegment = 0 },
		"the last entry ends before the size": func(f *object.Function) { f.Fixups = f.Fixups[:2] },
		"code follows the table":              func(f *object.Function) { f.Bytes[15] = 0x40 },
	} {
		if _, ok := withoutPadding(switchTable(edit), 15); ok {
			t.Errorf("trimmed although %s", name)
		}
	}
}

func TestPaddingAfterATailJumpIsNotPartOfTheFunction(t *testing.T) {
	if f, ok := withoutPadding(tailCall(nil), 6); !ok || len(f.Bytes) != 6 || len(f.Mask) != 6 {
		t.Errorf("trimmed %v to %d bytes, want 6", ok, len(f.Bytes))
	}
	for name, edit := range map[string]func(*object.Function){
		"the jump has no relocation":      func(f *object.Function) { f.Fixups = nil },
		"the relocation is absolute":      func(f *object.Function) { f.Fixups[0].Relative = false },
		"the jump stays in the object":    func(f *object.Function) { f.Fixups[0].TargetSegment = 1 },
		"it is a call, which returns":     func(f *object.Function) { f.Bytes[1] = 0xe8 },
		"code follows the jump":           func(f *object.Function) { f.Bytes[7] = 0x40 },
		"a relocation covers the padding": func(f *object.Function) { f.Mask[8] = true },
	} {
		if _, ok := withoutPadding(tailCall(edit), 6); ok {
			t.Errorf("trimmed although %s", name)
		}
	}
}
