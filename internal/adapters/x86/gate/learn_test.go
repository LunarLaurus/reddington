package gate

import (
	"testing"

	"reddington/internal/adapters/x86/coff"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

// learnFrom compiles nothing: it walks fn, a function of one program, against the target of another.
func learnFrom(t *testing.T, fn x86fixture.Func, target []byte, size int, starts ...uint32) (map[uint32]uint32, bool) {
	t.Helper()
	obj, err := coff.Parse(x86fixture.COFF([]x86fixture.Func{fn}))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := obj.Functions()
	if err != nil {
		t.Fatal(err)
	}
	img, err := pe.Parse(x86fixture.PE(0x400000, target))
	if err != nil {
		t.Fatal(err)
	}
	v := &Variants{img: img, syms: symbolResolver{fromNames: true}}
	start := func(a uint32) bool {
		for _, s := range starts {
			if s == a {
				return true
			}
		}
		return false
	}
	return v.Learn(Variant{Function: fs[0], obj: obj}, 0x401000, size, start)
}

func TestTheAddressesOfAnotherProgramAreLearned(t *testing.T) {
	// call fn_10000000; mov eax,[g_10002000+4]; call fn_10000000; ret
	fn := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0xe8, 0, 0, 0, 0, 0xa1, 4, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3}, Refs: []x86fixture.Ref{
		{Offset: 1, Symbol: "?fn_10000000@@YAHXZ", Rel: true}, {Offset: 6, Symbol: "?g_10002000@@3HA"}, {Offset: 11, Symbol: "?fn_10000000@@YAHXZ", Rel: true}}}
	target := make([]byte, 0x90)
	put(target, 0, 0xe8, 0, 0, 0, 0, 0xa1, 0x64, 0x10, 0x40, 0, 0xe8, 0, 0, 0, 0, 0xc3)
	rel32(target, 1, 0x80)
	rel32(target, 11, 0x80)
	got, ok := learnFrom(t, fn, target, 16)
	if !ok || len(got) != 2 || got[0x10000000] != 0x401080 || got[0x10002000] != 0x401060 {
		t.Errorf("learned %x, %v", got, ok)
	}
	rel32(target, 11, 0x70) // the second call goes elsewhere: one name cannot be both
	if got, ok = learnFrom(t, fn, target, 16); ok {
		t.Errorf("one name stands for two functions: %x", got)
	}
	rel32(target, 11, 0x80)
	target[15] = 0xc2 // another instruction
	if got, ok = learnFrom(t, fn, target, 16); ok {
		t.Errorf("another function was taken: %x", got)
	}
}

func TestATailJumpIsLearnedWhereItEntersAFunction(t *testing.T) {
	fn := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x40, 0xe9, 0, 0, 0, 0}, Refs: []x86fixture.Ref{{Offset: 2, Symbol: "?fn_10000000@@YAHXZ", Rel: true}}}
	target := make([]byte, 0x90)
	put(target, 0, 0x40, 0xeb, 0x3d) // inc eax; jmp 0x401040
	put(target, 0x40, 0xe9, 0, 0, 0, 0)
	rel32(target, 0x41, 0x80)
	if got, ok := learnFrom(t, fn, target, 3, 0x401000, 0x401080); !ok || got[0x10000000] != 0x401080 {
		t.Errorf("learned %x, %v", got, ok)
	}
	if got, ok := learnFrom(t, fn, target, 3, 0x401000); ok {
		t.Errorf("a jump that enters no function was taken: %x", got)
	}
}
