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
