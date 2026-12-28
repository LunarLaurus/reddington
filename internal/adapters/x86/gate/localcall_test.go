package gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
)

// An 0xE8 byte inside another instruction's immediate is not a call, so a constant that differs stays a difference even
// when its bytes read as a displacement to a placed function.
func TestAnE8InsideAnImmediateIsNotADirectCall(t *testing.T) {
	const gName = "@g$qv"
	// mov eax, 0x00000ae8; the bytes after the 0xE8 read as a call from offset 1 to offset 16.
	code := []byte{0xb8, 0xe8, 0x0a, 0, 0, 0, 0x90, 0x90, 0x90, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3}
	obj := &object.Object{Format: "omf", Segments: []*object.Segment{{
		Name: "_TEXT", Class: "CODE", Code: true, Length: uint32(len(code)), Data: code, Mask: make([]bool, len(code)),
	}}, Publics: []object.Public{{Name: "@f$qv", Segment: 0, Offset: 0}, {Name: gName, Segment: 0, Offset: 16}}}
	img, _ := targetImage(t, dtorBytes, baseBytes)
	fn := inlineFunction()
	target := cat(code[:2], le32(tDtorAt-(fn.Address+6)), code[6:fn.Size])

	v, err := compare(obj, fn, img, target, 0, symbolResolver{explicit: map[string]uint32{gName: tDtorAt}})
	if err != nil || v.Same || v.FirstDiff == nil || *v.FirstDiff != 2 {
		t.Fatalf("a constant passed as a call: same=%v reason=%q err=%v", v.Same, v.Reason, err)
	}
}

// A compiler may write a call to another function of the same file with no fixup, so the displacement is that of the object's
// layout. While the file does not hold every function between the two, that layout is not the target's.
func TestDirectCallToAFunctionOfTheSameSegment(t *testing.T) {
	const gName = "@g$qv"
	code := []byte{0x55, 0x8b, 0xec, 0xe8, 8, 0, 0, 0, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3}
	obj := &object.Object{Format: "omf", Segments: []*object.Segment{{
		Name: "_TEXT", Class: "CODE", Code: true, Length: uint32(len(code)), Data: code, Mask: make([]bool, len(code)),
	}}, Publics: []object.Public{{Name: "@f$qv", Segment: 0, Offset: 0}, {Name: gName, Segment: 0, Offset: 16}}}
	img, target := targetImage(t, dtorBytes, baseBytes) // the target's f calls the address tDtorAt

	v, err := compare(obj, inlineFunction(), img, target, 0, symbolResolver{explicit: map[string]uint32{gName: tDtorAt}})
	if err != nil || !v.Same {
		t.Fatalf("the callee is where the map says: same=%v reason=%q err=%v", v.Same, v.Reason, err)
	}
	for name, syms := range map[string]map[string]uint32{"no address": {}, "another address": {gName: tBaseAt}} {
		v, err = compare(obj, inlineFunction(), img, target, 0, symbolResolver{explicit: syms})
		if err != nil || v.Same {
			t.Fatalf("%s: same=%v reason=%q err=%v", name, v.Same, v.Reason, err)
		}
	}
}
