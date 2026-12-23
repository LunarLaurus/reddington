package ctors

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// startupCode is Widget Workshop's 0x410394 byte for byte: the start-up function that constructs the static object at
// 0x4a2558 with the constructor at 0x4102bb, inside an exception frame whose table is at 0x4900b6.
var startupCode = []byte{0x55, 0x8b, 0xec, 0x83, 0xc4, 0xe0, 0xb8, 0xb6, 0x00, 0x49, 0x00, 0xe8, 0x28, 0xd7, 0x06, 0x00,
	0x66, 0xc7, 0x45, 0xf0, 0x08, 0x00, 0x68, 0x58, 0x25, 0x4a, 0x00, 0xe8, 0x07, 0xff, 0xff, 0xff, 0x59, 0x8b, 0x45, 0xe0,
	0x64, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x8b, 0xe5, 0x5d, 0xc3}

// fakeImage serves the bytes the reader looks up in the target: the table's header and the type descriptor.
type fakeImage map[uint32][]byte

func (m fakeImage) ReadAt(va uint32, n int) ([]byte, error) {
	for at, b := range m {
		if va >= at && int(va-at)+n <= len(b) {
			return b[va-at : int(va-at)+n], nil
		}
	}
	return nil, errors.New("not in the image")
}

// descriptor is a Borland type descriptor of a class of size bytes called name, with its destructor at dtor.
func descriptor(size uint32, name string, dtor uint32) []byte {
	d := make([]byte, 0x30)
	copy(d[0:], le(size))
	d[6] = 0x30
	copy(d[0x28:], le(dtor))
	return append(d, append([]byte(name), 0)...)
}

func startupImage(name string) fakeImage {
	return fakeImage{0x4900a6: le(0x4103d2), 0x4103d2: descriptor(1, name, 0x41036e)}
}

func TestAStartupFunctionIsReadWithItsClassFromTheTypeDescriptor(t *testing.T) {
	s, why := ReadStartup(startupCode, 0x410394, startupImage("CWHInstanceInit"))
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	want := Startup{Table: 0x4900b6, Object: 0x4a2558, Ctor: 0x4102bb, Dtor: 0x41036e, Descriptor: 0x4103d2,
		Class: "CWHInstanceInit", Size: 1}
	if s != want {
		t.Fatalf("read %+v, want %+v", s, want)
	}
	c := StartupCandidates(s, []string{"-3"})[0]
	src := c.Render(0x410394, 46)
	wantSrc := "// 0x00410394 MATCH flags=-3 size=46\n\nstruct CWHInstanceInit {\n    CWHInstanceInit();\n" +
		"    ~CWHInstanceInit();\n};\n\nCWHInstanceInit g_004a2558;\n"
	if src != wantSrc {
		t.Errorf("source:\n%s\nwant:\n%s", src, wantSrc)
	}
	for name, addr := range map[string]uint32{"@CWHInstanceInit@$bctr$qv": 0x4102bb, "@CWHInstanceInit@$bdtr$qv": 0x41036e,
		"@$xt$15CWHInstanceInit": 0x4103d2} {
		if c.Symbols[name] != addr {
			t.Errorf("symbol %s = %#x, want %#x (all: %v)", name, c.Symbols[name], addr, c.Symbols)
		}
	}
	big := fakeImage{0x4900a6: le(0x4103d2), 0x4103d2: descriptor(12, "CWHInstanceInit", 0x41036e)}
	s, _ = ReadStartup(startupCode, 0x410394, big)
	if src := StartupCandidates(s, []string{"-3"})[0].Render(0x410394, 46); !strings.Contains(src, "    char d[12];\n") {
		t.Errorf("a 12-byte class:\n%s", src)
	}
}

// exitCode is Widget Workshop's 0x4103c2, the exit function right after startupCode: the destructor called on the object
// with flags 2.
var exitCode = []byte{0x6a, 0x02, 0x68, 0x58, 0x25, 0x4a, 0x00, 0xe8, 0xa0, 0xff, 0xff, 0xff, 0x83, 0xc4, 0x08, 0xc3}

func TestTheExitFunctionRightAfterTheStartupFunctionGoesWithIt(t *testing.T) {
	img := startupImage("CWHInstanceInit")
	img[0x4103c2] = exitCode
	s, why := ReadStartup(startupCode, 0x410394, img)
	if why != "" || s.Exit != 0x4103c2 {
		t.Fatalf("Exit = %#x, %q; want 0x4103c2", s.Exit, why)
	}
	cands := StartupCandidates(s, []string{"-3 -O1"})
	c := cands[0]
	if len(c.Extra) != 1 || c.Extra[0] != (Header{Address: 0x4103c2, Size: 16}) {
		t.Errorf("Extra = %+v", c.Extra)
	}
	// The same source without the exit function comes next: a project may hold that function in a file of its own already.
	if len(cands) != 2 || len(cands[1].Extra) != 0 || strings.Contains(cands[1].Render(0x410394, 46), "0x004103c2") {
		t.Errorf("the form without the exit function: %d candidates, %+v", len(cands), cands[len(cands)-1])
	}
	src := c.Render(0x410394, 46)
	if !strings.HasPrefix(src, "// 0x00410394 MATCH flags=-3 -O1 size=46\n// 0x004103c2 MATCH flags=-3 -O1 size=16\n\nstruct") {
		t.Errorf("source:\n%s", src)
	}
	// Under several switch sets every set is tried with both functions before any set is tried with the start-up function
	// alone: one that holds both under the second set must not lose to the start-up function alone under the first.
	var order []string
	for _, c := range StartupCandidates(s, []string{"-3 -r-", "-3 -O1"}) {
		order = append(order, fmt.Sprintf("%s/%d", c.Flags, len(c.Extra)))
	}
	if got := strings.Join(order, " "); got != "-3 -r-/1 -3 -O1/1 -3 -r-/0 -3 -O1/0" {
		t.Errorf("candidate order %q", got)
	}
	other := append([]byte(nil), exitCode...)
	other[3] = 0x5c // another object
	img[0x4103c2] = other
	if s, _ := ReadStartup(startupCode, 0x410394, img); s.Exit != 0 {
		t.Errorf("the exit function of another object went with it: %#x", s.Exit)
	}
	if s, _ := ReadStartup(startupCode, 0x410394, startupImage("CWHInstanceInit")); s.Exit != 0 ||
		len(StartupCandidates(s, []string{"-3"})[0].Extra) != 0 {
		t.Errorf("no exit function in the image: %+v", s)
	}
}

func TestWhatIsNotAStartupFunctionIsRefused(t *testing.T) {
	bad := func(at int, b byte) []byte {
		c := append([]byte(nil), startupCode...)
		c[at] = b
		return c
	}
	for name, tc := range map[string]struct {
		code []byte
		img  fakeImage
	}{
		"a class name that is no identifier": {startupCode, startupImage("operator<")},
		"a name that is empty":               {startupCode, startupImage("")},
		"no descriptor in the image":         {startupCode, fakeImage{0x4900a6: le(0x4103d2)}},
		"no frame":                           {bad(3, 0x90), startupImage("CWHInstanceInit")},
		"two arguments to the constructor":   {bad(32, 0x58), startupImage("CWHInstanceInit")},
		"cut short":                          {startupCode[:40], startupImage("CWHInstanceInit")},
	} {
		if s, why := ReadStartup(tc.code, 0x410394, tc.img); why == "" {
			t.Errorf("%s: read %+v", name, s)
		}
	}
}
