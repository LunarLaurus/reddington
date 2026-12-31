package msvc

import (
	"encoding/binary"
	"reflect"
	"testing"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

// codeBuilder assembles a synthetic text section at 0x401000.
type codeBuilder struct{ buf []byte }

func (c *codeBuilder) here() uint32 { return 0x401000 + uint32(len(c.buf)) } //nolint:gosec // G115: a small test buffer

func (c *codeBuilder) emit(b ...byte) { c.buf = append(c.buf, b...) }

// call emits a direct call to target.
func (c *codeBuilder) call(target uint32) {
	rel := target - (c.here() + 5)
	c.emit(0xE8)
	c.buf = binary.LittleEndian.AppendUint32(c.buf, rel)
}

func (c *codeBuilder) padTo(addr uint32) {
	for c.here() < addr {
		c.emit(0xCC)
	}
}

func textImage(t *testing.T, c *codeBuilder) *pe.Image {
	t.Helper()
	img, err := pe.Parse(x86fixture.PEWithExports(testBase, c.buf, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestANewExpressionGivesTheSizeAndTheConstructor(t *testing.T) {
	const opNew, ctorA, ctorB = 0x401100, 0x401200, 0x401300
	c := &codeBuilder{}
	// push 0x18; call new; add esp,4; test eax,eax; jz +7; mov ecx,eax; call ctorA; ret
	c.emit(0x6A, 0x18)
	c.call(opNew)
	c.emit(0x83, 0xC4, 0x04, 0x85, 0xC0, 0x74, 0x07, 0x8B, 0xC8)
	c.call(ctorA)
	c.emit(0xC3)
	// push 0x1234; call new; mov esi,eax; mov ecx,esi; call ctorB; ret
	site2 := c.here()
	c.emit(0x68, 0x34, 0x12, 0x00, 0x00)
	c.call(opNew)
	c.emit(0x8B, 0xF0, 0x8B, 0xCE)
	c.call(ctorB)
	c.emit(0xC3)
	// push 8; call other (not new); mov ecx,eax; call ctorA
	c.emit(0x6A, 0x08)
	c.call(0x401500)
	c.emit(0x8B, 0xC8)
	c.call(ctorA)
	c.emit(0xC3)
	// push 4; call new; call ctorA with ecx not the block
	c.emit(0x6A, 0x04)
	c.call(opNew)
	c.emit(0x33, 0xC9)
	c.call(ctorA)
	c.emit(0xC3)
	c.padTo(0x401600)
	got, err := NewSites(textImage(t, c), map[uint32]bool{opNew: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []NewSite{{Site: 0x401000, Size: 0x18, Ctor: ctorA}, {Site: site2, Size: 0x1234, Ctor: ctorB}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sites %+v, want %+v", got, want)
	}
}

func TestANewThroughAnImportSlotIsFound(t *testing.T) {
	const slot, ctor = 0x402010, 0x401200
	c := &codeBuilder{}
	c.emit(0x6A, 0x30, 0xFF, 0x15, 0x10, 0x20, 0x40, 0x00) // push 0x30; call [0x402010]
	c.emit(0x83, 0xC4, 0x04, 0x8B, 0xC8)
	c.call(ctor)
	c.emit(0xC3)
	c.padTo(0x401300)
	got, err := NewSites(textImage(t, c), nil, map[uint32]bool{slot: true})
	if err != nil || !reflect.DeepEqual(got, []NewSite{{Site: 0x401000, Size: 0x30, Ctor: ctor}}) {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestTheLikeliestUnnamedOperatorNewIsTheFunctionCalledWithASmallSizeAndItsArgumentPopped(t *testing.T) {
	const opNew, other, notASize = 0x401100, 0x401200, 0x401300
	c := &codeBuilder{}
	for i := 0; i < 3; i++ {
		c.emit(0x6A, 0x54) // push 0x54; call new; cmp eax,ebx; pop ecx
		c.call(opNew)
		c.emit(0x3B, 0xC3, 0x59, 0xC3)
	}
	c.emit(0x6A, 0x10) // push 0x10; call other; add esp,4
	c.call(other)
	c.emit(0x83, 0xC4, 0x04, 0xC3)
	c.emit(0x68, 0x1F, 0x14, 0x47, 0x00) // push 0x47141f (an address); call new; pop ecx
	c.call(notASize)
	c.emit(0x59, 0xC3)
	c.emit(0x6A, 0x08) // push 8; call other2; add esp,8: two arguments are popped, so it is not operator new
	c.call(0x401400)
	c.emit(0x83, 0xC4, 0x08, 0xC3)
	c.padTo(0x401500)
	got := NewCandidates(textImage(t, c))
	want := map[uint32]int{opNew: 3, other: 1}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("candidates %v, want %v", got, want)
	}
}

func TestOperatorNewIsFoundByItsExportAndImportNames(t *testing.T) {
	exports := []pe.Export{{Name: "?Other@@YAXXZ", VA: 0x401010}, {Name: OperatorNewName, VA: 0x401020}}
	imports := map[uint32]string{0x402000: "MSVCRT.dll!" + OperatorNewName, 0x402004: "MSVCRT.dll!??3@YAXPAX@Z"}
	direct, slots := OperatorNew(exports, imports)
	wantDirect, wantSlots := map[uint32]bool{0x401020: true}, map[uint32]bool{0x402000: true}
	if !reflect.DeepEqual(direct, wantDirect) || !reflect.DeepEqual(slots, wantSlots) {
		t.Errorf("direct %v slots %v", direct, slots)
	}
}
