package ehparent

import (
	"encoding/binary"
	"testing"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

func le(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// callRel is the displacement of a call at from to the function at to.
func callRel(from, to uint32) uint32 { return to - (from + 5) }

func put(buf []byte, at int, parts ...[]byte) {
	for _, p := range parts {
		copy(buf[at:], p)
		at += len(p)
	}
}

const (
	base       = 0x401000
	dataBase   = 0x402000
	parentP    = base + 0x00 // push handler1; ret
	funcletA   = base + 0x10 // named by funcinfo 1's unwind map; its handler is pushed by parentP only
	handler1   = base + 0x14 // mov eax, funcinfo1; jmp
	realDtor   = base + 0x20 // mov [ecx], imm; jmp: a destructor, called from code, in no unwind map
	callerQ    = base + 0x40 // calls realDtor
	funcletB   = base + 0x60 // named by funcinfo 2; its handler is pushed by two functions
	handler2   = base + 0x70
	pushTwiceA = base + 0x80
	pushTwiceB = base + 0x90
	funcletC   = base + 0xa0 // named by funcinfo 3; no handler loads funcinfo 3
	funcinfo1  = dataBase
	funcinfo2  = dataBase + 0x40
	funcinfo3  = dataBase + 0x80
)

func fixture(t *testing.T) (*pe.Image, []uint32, []Func) {
	t.Helper()
	text := make([]byte, 0x200)
	for i := range text {
		text[i] = 0xcc
	}
	put(text, 0x00, []byte{0x68}, le(handler1), []byte{0xc3})
	put(text, 0x10, []byte{0x59, 0xc3, 0xcc, 0xcc})
	put(text, 0x14, []byte{0xb8}, le(funcinfo1), []byte{0xe9}, le(0))
	put(text, 0x20, []byte{0xc7, 0x01}, le(0x549978), []byte{0xe9}, le(0))
	put(text, 0x40, []byte{0xe8}, le(callRel(callerQ, realDtor)), []byte{0xc3})
	put(text, 0x60, []byte{0x59, 0xc3, 0xcc, 0xcc})
	put(text, 0x70, []byte{0xb8}, le(funcinfo2), []byte{0xe9}, le(0))
	put(text, 0x80, []byte{0x68}, le(handler2), []byte{0xc3})
	put(text, 0x90, []byte{0x68}, le(handler2), []byte{0xc3})
	put(text, 0xa0, []byte{0x59, 0xc3})
	data := make([]byte, 0x200)
	for _, info := range []struct{ at, unwind, action uint32 }{
		{funcinfo1, funcinfo1 + 0x20, funcletA}, {funcinfo2, funcinfo2 + 0x20, funcletB}, {funcinfo3, funcinfo3 + 0x20, funcletC}} {
		off := int(info.at - dataBase)
		put(data, off, le(0x19930520), le(1), le(info.unwind))
		put(data, off+0x20, le(0xffffffff), le(info.action))
	}
	img, err := pe.Parse(x86fixture.PEWithData(0x400000, text, data))
	if err != nil {
		t.Fatal(err)
	}
	starts := []uint32{parentP, funcletA, realDtor, callerQ, funcletB, pushTwiceA, pushTwiceB, funcletC}
	owners := []Func{{parentP, 6}, {funcletA, 4}, {realDtor, 12}, {callerQ, 6}, {funcletB, 4}, {pushTwiceA, 6}, {pushTwiceB, 6},
		{funcletC, 2}}
	return img, starts, owners
}

// A function that an unwind table names as a cleanup action belongs to the function whose handler loads that table. Anything
// the chain does not prove is left alone: a destructor reached by a call, a table whose handler two functions push, a table
// no handler loads.
func TestAnUnwindFuncletBelongsToTheFunctionThatPushesItsHandler(t *testing.T) {
	img, starts, owners := fixture(t)
	got := Find(img, starts, owners)
	if got[funcletA] != parentP {
		t.Errorf("funclet A: parent 0x%08x, want 0x%08x", got[funcletA], parentP)
	}
	for _, a := range []uint32{realDtor, callerQ, parentP, funcletB, funcletC, pushTwiceA} {
		if p, ok := got[a]; ok {
			t.Errorf("0x%08x was given parent 0x%08x, but nothing proves it", a, p)
		}
	}
	if len(got) != 1 {
		t.Errorf("got %v, want only funclet A", got)
	}
}

func TestAHandlerThatIsAFunctionStartBelongsToTheSameParent(t *testing.T) {
	img, starts, owners := fixture(t)
	starts = append(starts, handler1)
	got := Find(img, starts, owners)
	if got[handler1] != parentP {
		t.Errorf("handler: parent 0x%08x, want 0x%08x", got[handler1], parentP)
	}
}
