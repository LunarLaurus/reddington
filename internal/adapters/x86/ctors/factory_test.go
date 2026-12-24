package ctors

import (
	"strings"
	"testing"
)

const (
	facFunc    = 0x401000
	facHandler = 0x401100
	facFunclet = 0x4010f0
	facCtor    = 0x401200
	facNew     = 0x401300
	facDelete  = 0x401400
	facLib     = 0x401500
	facInfo    = 0x402000
)

func rel(from, at int, to uint32) []byte { return le(to - uint32(from+at+5)) } //nolint:gosec // G115: test addresses

// newFunction is the code of `return new T;` for a class with a constructor and an exception frame: push -1; push handler; the
// frame; push size; call new; the constructor on the result when it is not null; the frame closed.
func newFunction(size byte) []byte {
	return cat(
		[]byte{0x6a, 0xff, 0x68}, le(facHandler), []byte{0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0, 0x51},
		[]byte{0x6a, size, 0xe8}, rel(facFunc, 0x18, facNew), []byte{0x83, 0xc4, 0x04, 0x89, 0x44, 0x24, 0x00, 0x85, 0xc0},
		[]byte{0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0, 0x74, 0x16, 0x8b, 0xc8, 0xe8}, rel(facFunc, 0x32, facCtor),
		[]byte{0x8b, 0x4c, 0x24, 0x04, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3},
		[]byte{0x8b, 0x4c, 0x24, 0x04, 0x33, 0xc0, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3})
}

// factoryImage is the program around it: the handler, the table it loads, the unwind funclet the table names (which calls
// delete, with or without the caller's cleanup) and the run-time library's handler it jumps to.
func factoryImage(cleanup bool) fakeImage {
	funclet := cat([]byte{0x8b, 0x45, 0xf0, 0x50, 0xe8}, rel(facFunclet, 4, facDelete))
	if cleanup {
		funclet = append(funclet, 0x59)
	}
	funclet = append(funclet, 0xc3)
	handler := cat([]byte{0xb8}, le(facInfo), []byte{0xe9}, rel(facHandler, 5, facLib)[:0], le(facLib-(facHandler+10)))
	info := cat(le(0x19930520), le(1), le(facInfo+0x20), make([]byte, 20), le(0xffffffff), le(facFunclet))
	return fakeImage{facFunclet: funclet, facHandler: handler, facInfo: info}
}

func TestANewExpressionIsReadFromTheCodeAndTheTargetsFunclet(t *testing.T) {
	code := newFunction(0x3c)
	f, why := ReadFactory(code, facFunc, factoryImage(true))
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if f.New != facNew || f.Ctor != facCtor || f.Size != 0x3c || f.Delete != facDelete || f.DeletePops || f.Frame != facLib || f.Handler != facHandler {
		t.Fatalf("factory = %+v", f)
	}
	if f, why = ReadFactory(code, facFunc, factoryImage(false)); why != "" || !f.DeletePops {
		t.Fatalf("without the caller's cleanup: %+v, %q", f, why)
	}
	f, _ = ReadFactory(code, facFunc, factoryImage(true))
	cands := FactoryCandidates(f, []string{"/O2"})
	if len(cands) != 1 || cands[0].Flags != "/O2 /GX" || cands[0].Symbols["___CxxFrameHandler"] != facLib {
		t.Fatalf("candidates = %+v", cands)
	}
	src := cands[0].Render(facFunc, len(code))
	for _, want := range []string{"// 0x00401000 MATCH flags=/O2 /GX size=",
		"struct fn_00401300\n{\n    void* operator new(unsigned int);\n};\n",
		"struct fn_00401400 : fn_00401300\n{\n    void operator delete(void*);\n};\n",
		"struct fn_00401200 : fn_00401400\n{\n    fn_00401200();\n    char pad[60];\n};\n",
		"fn_00401200* fn_00401000()\n{\n    return new fn_00401200;\n}\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	// A delete that pops its own argument (no cleanup in the funclet) is a __stdcall delete.
	noCleanup, _ := ReadFactory(code, facFunc, factoryImage(false))
	if src := FactoryCandidates(noCleanup, []string{"/O2"})[0].Render(facFunc, len(code)); !strings.Contains(src,
		"void __stdcall operator delete(void*);") {
		t.Errorf("source:\n%s", src)
	}
}

func TestWhatIsNotANewExpressionIsRefused(t *testing.T) {
	good := newFunction(0x3c)
	img := factoryImage(false)
	cases := map[string]struct {
		code []byte
		img  fakeImage
	}{
		"no exception frame": {good[3:], img},
		"a third call":       {cat(good[:len(good)-1], []byte{0xe8, 0, 0, 0, 0, 0xc3}), img},
		"a table with two states": {good, fakeImage{facFunclet: img[facFunclet], facHandler: img[facHandler],
			facInfo: cat(le(0x19930520), le(2), le(facInfo+0x20), make([]byte, 20), le(0xffffffff), le(facFunclet))}},
		"no handler in the target": {good, fakeImage{}},
		"a funclet that is not a delete": {good, fakeImage{facHandler: img[facHandler], facInfo: img[facInfo],
			facFunclet: []byte{0x33, 0xc0, 0xc3}}},
	}
	for name, c := range cases {
		if _, why := ReadFactory(c.code, facFunc, c.img); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The exception switch is added to a set only when it is not there, and a set that becomes one already listed is dropped: once
// a landed function says flags=/O2 /GX, that set is among the matched list's most used, next to /O2.
func TestTheExceptionSwitchIsAddedOnceAndNoSetRepeats(t *testing.T) {
	f, why := ReadFactory(newFunction(0x3c), facFunc, factoryImage(true))
	if why != "" {
		t.Fatal(why)
	}
	cands := FactoryCandidates(f, []string{"/O2", "/O2 /GX"})
	if len(cands) != 1 || cands[0].Flags != "/O2 /GX" {
		t.Fatalf("candidates = %+v, want one under /O2 /GX", cands)
	}
	cands = FactoryCandidates(f, []string{"/O2 /GX", "/O1", "/O2"})
	if len(cands) != 2 || cands[0].Flags != "/O2 /GX" || cands[1].Flags != "/O1 /GX" {
		t.Fatalf("candidates = %+v, want /O2 /GX then /O1 /GX", cands)
	}
	if got := FactoryCandidates(f, []string{"/O2 /GX /Gy"}); len(got) != 1 || got[0].Flags != "/O2 /GX /Gy" {
		t.Errorf("a set with /GX in the middle: %+v", got)
	}
}
