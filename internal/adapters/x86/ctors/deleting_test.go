package ctors

import (
	"strings"
	"testing"
)

// deleting is a scalar deleting destructor at va: push esi; mov esi,ecx; call dtor; test byte [esp+8],1; je; push esi;
// call release; cleanup; mov eax,esi; pop esi; ret 4.
func deleting(va, dtor, release uint32, cleanup []byte) []byte {
	skip := byte(6 + len(cleanup))
	return cat(prologue, call(va, 3, dtor), []byte{0xf6, 0x44, 0x24, 0x08, 0x01, 0x74, skip, 0x56},
		call(va, 16, release), cleanup, []byte{0x8b, 0xc6, 0x5e, 0xc2, 0x04, 0x00})
}

func TestADeletingDestructorIsRead(t *testing.T) {
	va := uint32(0x402730)
	for name, tc := range map[string]struct {
		cleanup []byte
		pops    bool
		size    int
	}{
		"add esp,4": {[]byte{0x83, 0xc4, 0x04}, false, 30},
		"pop ecx":   {[]byte{0x59}, false, 28},
		"none":      {nil, true, 27},
	} {
		code := deleting(va, 0x402720, 0x4273d0, tc.cleanup)
		if len(code) != tc.size {
			t.Fatalf("%s: fixture is %d bytes, want %d", name, len(code), tc.size)
		}
		d, why := ReadDeleting(code, va)
		if why != "" {
			t.Fatalf("%s: refused: %s", name, why)
		}
		if d.Dtor != 0x402720 || d.Release != 0x4273d0 || d.ReleasePops != tc.pops {
			t.Errorf("%s: read %+v", name, d)
		}
	}
	d, _ := ReadDeleting(deleting(va, 0x402720, 0x4273d0, []byte{0x83, 0xc4, 0x04}), va)
	src := DeletingCandidates(d, []string{"/O2"})[0].Render(va, 30)
	for _, want := range []string{"// 0x00402730 MATCH flags=/O2 size=30\n", "extern void fn_004273d0(void*);\n",
		"struct S\n{\n    void fn_00402720();\n    S* fn_00402730(unsigned int);\n};\n",
		"S* S::fn_00402730(unsigned int p0)\n{\n    fn_00402720();\n    if (p0 & 1)\n        fn_004273d0(this);\n    return this;\n}\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	d, _ = ReadDeleting(deleting(va, 0x402720, 0x4273d0, nil), va)
	if src := DeletingCandidates(d, []string{"/O2"})[0].Render(va, 27); !strings.Contains(src, "extern void __stdcall fn_004273d0(void*);") {
		t.Errorf("a release that pops its argument:\n%s", src)
	}
}

func TestWhatIsNotADeletingDestructorIsRefused(t *testing.T) {
	va := uint32(0x402730)
	good := deleting(va, 0x402720, 0x4273d0, []byte{0x83, 0xc4, 0x04})
	bad := func(at int, b byte) []byte {
		c := append([]byte(nil), good...)
		c[at] = b
		return c
	}
	for name, code := range map[string][]byte{
		"another flag bit":     bad(12, 0x02),
		"another flag offset":  bad(11, 0x0c),
		"another ret":          bad(28, 0x08),
		"no prologue":          bad(0, 0x57),
		"cut short":            good[:20],
		"a constructor":        cat(prologue, call(va, 3, 0x401000), []byte{0xc7, 0x06}, le(0x4a1fe0), epilogue),
		"this not passed back": bad(15, 0x57),
	} {
		if d, why := ReadDeleting(code, va); why == "" {
			t.Errorf("%s: read %+v", name, d)
		}
	}
}
