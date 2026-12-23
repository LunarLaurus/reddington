package ctors

import (
	"strings"
	"testing"
)

// Two Widget Workshop destructors (Borland C++ 4.52), byte for byte. borlandDirect at 0x432d87 releases this directly;
// borlandTemp at 0x42984d copies this to a local first.
var (
	borlandDirect = []byte{0x55, 0x8b, 0xec, 0x83, 0x7d, 0x08, 0x00, 0x74, 0x23, 0xa1, 0x30, 0x43, 0x4a, 0x00, 0xff, 0x08,
		0x6a, 0x00, 0xff, 0x75, 0x08, 0xe8, 0xa5, 0xb2, 0xff, 0xff, 0x83, 0xc4, 0x08, 0xf6, 0x45, 0x0c, 0x01, 0x74, 0x09,
		0xff, 0x75, 0x08, 0xe8, 0x9e, 0xfa, 0x04, 0x00, 0x59, 0x5d, 0xc3}
	borlandTemp = []byte{0x55, 0x8b, 0xec, 0x51, 0x83, 0x7d, 0x08, 0x00, 0x74, 0x29, 0xa1, 0x30, 0x43, 0x4a, 0x00, 0xff,
		0x08, 0x6a, 0x00, 0xff, 0x75, 0x08, 0xe8, 0x93, 0xd0, 0x03, 0x00, 0x83, 0xc4, 0x08, 0xf6, 0x45, 0x0c, 0x01, 0x74,
		0x0f, 0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0xff, 0x75, 0xfc, 0xe8, 0xd1, 0x8f, 0x05, 0x00, 0x59, 0x59, 0x5d, 0xc3}
)

func TestABorlandDestructorIsRead(t *testing.T) {
	for name, tc := range map[string]struct {
		code []byte
		va   uint32
		want BorlandDeleting
	}{
		"direct": {borlandDirect, 0x432d87, BorlandDeleting{Counter: 0x4a4330, Base: 0x42e046, Release: 0x482850}},
		"temp":   {borlandTemp, 0x42984d, BorlandDeleting{Counter: 0x4a4330, Base: 0x4668fb, Release: 0x482850, Temp: true}},
	} {
		d, why := ReadBorlandDeleting(tc.code, tc.va)
		if why != "" {
			t.Fatalf("%s: refused: %s", name, why)
		}
		if d != tc.want {
			t.Errorf("%s: read %+v, want %+v", name, d, tc.want)
		}
	}
	d, _ := ReadBorlandDeleting(borlandDirect, 0x432d87)
	src := BorlandDeletingCandidates(d, []string{"-3 -r-"})[0].Render(0x432d87, 46)
	want := "// 0x00432d87 MATCH flags=-3 -r- size=46\n\nextern int* g_004a4330;\nextern void fn_0042e046(void* p, int flags);\n" +
		"extern void fn_00482850(void* p);\n\nvoid fn_00432d87(void* p, int flags)\n{\n    if (p) {\n        --*g_004a4330;\n" +
		"        fn_0042e046(p, 0);\n        if (flags & 1)\n            fn_00482850(p);\n    }\n}\n"
	if src != want {
		t.Errorf("direct source:\n%s\nwant:\n%s", src, want)
	}
	d, _ = ReadBorlandDeleting(borlandTemp, 0x42984d)
	src = BorlandDeletingCandidates(d, []string{"-3 -r-"})[0].Render(0x42984d, 54)
	if !strings.Contains(src, "        if (flags & 1) {\n            void* t = p;\n            fn_00482850(t);\n        }\n") {
		t.Errorf("temp source:\n%s", src)
	}
}

// borlandCounted is Widget Workshop's 0x410af4: a constructor that does nothing but count the object, written by
// Borland C++ for a class with a destructor and nothing to set.
var borlandCounted = []byte{0x55, 0x8b, 0xec, 0xa1, 0x30, 0x43, 0x4a, 0x00, 0xff, 0x00, 0x8b, 0x45, 0x08, 0x5d, 0xc3}

func TestABorlandConstructorThatOnlyCountsTheObjectIsRead(t *testing.T) {
	counter, why := ReadCounted(borlandCounted)
	if why != "" || counter != 0x4a4330 {
		t.Fatalf("ReadCounted = %#x, %q", counter, why)
	}
	src := CountedCandidates(counter, []string{"-3 -r-"})[0].Render(0x410af4, 15)
	want := "// 0x00410af4 MATCH flags=-3 -r- size=15\n\nextern int* g_004a4330;\n\nvoid* fn_00410af4(void* p)\n{\n" +
		"    ++*g_004a4330;\n    return p;\n}\n"
	if src != want {
		t.Errorf("source:\n%s\nwant:\n%s", src, want)
	}
	bad := func(at int, b byte) []byte {
		c := append([]byte(nil), borlandCounted...)
		c[at] = b
		return c
	}
	for name, code := range map[string][]byte{
		"decremented":         bad(9, 0x08),
		"another argument":    bad(12, 0x0c),
		"no frame":            bad(0, 0x90),
		"more after the ret":  append(append([]byte(nil), borlandCounted...), 0x90),
		"a destructor":        borlandDirect,
		"through another reg": bad(3, 0x8b),
	} {
		if c, why := ReadCounted(code); why == "" {
			t.Errorf("%s: read %#x", name, c)
		}
	}
}

func TestWhatIsNotABorlandDestructorIsRefused(t *testing.T) {
	bad := func(code []byte, at int, b byte) []byte {
		c := append([]byte(nil), code...)
		c[at] = b
		return c
	}
	for name, code := range map[string][]byte{
		"another flag bit":       bad(borlandDirect, 32, 0x02),
		"another base flag":      bad(borlandDirect, 17, 0x01),
		"the branch elsewhere":   bad(borlandDirect, 8, 0x22),
		"no null test":           bad(borlandDirect, 6, 0x01),
		"cut short":              borlandDirect[:30],
		"more after the return":  append(append([]byte(nil), borlandDirect...), 0x90),
		"a local never restored": bad(borlandTemp, 51, 0x5d),
		"an MSVC destructor":     deleting(0x402730, 0x402720, 0x4273d0, []byte{0x83, 0xc4, 0x04}),
	} {
		if d, why := ReadBorlandDeleting(code, 0x432d87); why == "" {
			t.Errorf("%s: read %+v", name, d)
		}
	}
}
