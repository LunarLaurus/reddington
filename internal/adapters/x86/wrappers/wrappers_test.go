package wrappers

import (
	"strings"
	"testing"
)

// data says where an address lies: data from 0x4a0000 to 0x4b0000, code from 0x400000 to 0x4a0000 here.
func data(va uint32) Where {
	switch {
	case va >= 0x4a0000 && va < 0x4b0000:
		return InData
	case va >= 0x400000 && va < 0x4a0000:
		return InCode
	}
	return Outside
}

func le(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// call is `call target` placed at va+at.
func call(va uint32, at int, target uint32) []byte {
	return cat([]byte{0xe8}, le(target-(va+uint32(at)+5))) //nolint:gosec // G115: test addresses
}

func TestAWrapperOfAGlobalsValueInAFrame(t *testing.T) {
	// push ebp; mov ebp,esp; push dword [0x4a270c]; call 0x416bf5; pop ecx; pop ebp; ret
	va := uint32(0x4332c7)
	code := cat([]byte{0x55, 0x8b, 0xec, 0xff, 0x35}, le(0x4a270c), call(va, 9, 0x416bf5), []byte{0x59, 0x5d, 0xc3})
	c, ok := Read(code, va, data)
	if !ok || c.Target != 0x416bf5 || len(c.Args) != 1 || c.Args[0].Kind != ArgGlobal || c.Args[0].Address != 0x4a270c {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
}

func TestPushesAreArgumentsInReverseOrder(t *testing.T) {
	// push 2; push 0x4a2558; call 0x41036e; add esp,8; ret
	va := uint32(0x4103c2)
	code := cat([]byte{0x6a, 0x02, 0x68}, le(0x4a2558), call(va, 7, 0x41036e), []byte{0x83, 0xc4, 0x08, 0xc3})
	c, ok := Read(code, va, data)
	if !ok || len(c.Args) != 2 || c.Args[0].Kind != ArgAddress || c.Args[0].Address != 0x4a2558 ||
		c.Args[1].Kind != ArgConst || c.Args[1].Value != 2 {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
}

func TestAParameterPassedOnAndAConstantReturned(t *testing.T) {
	// push ebp; mov ebp,esp; push dword [ebp+0xc]; push dword [ebp+8]; call 0x401000; add esp,8; mov al,1; pop ebp; ret
	va := uint32(0x402000)
	code := cat([]byte{0x55, 0x8b, 0xec, 0xff, 0x75, 0x0c, 0xff, 0x75, 0x08}, call(va, 9, 0x401000),
		[]byte{0x83, 0xc4, 0x08, 0xb0, 0x01, 0x5d, 0xc3})
	c, ok := Read(code, va, data)
	if !ok || c.Params != 2 || c.Args[0].Kind != ArgParam || c.Args[0].Param != 0 || c.Args[1].Param != 1 ||
		!c.ReturnsConst || c.ReturnValue != 1 || c.ReturnWidth != 1 {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
}

func TestAnArgumentLoadedThroughARegister(t *testing.T) {
	// mov eax,[esp+4]; push eax; call 0x401000; add esp,4; ret
	va := uint32(0x403000)
	code := cat([]byte{0x8b, 0x44, 0x24, 0x04, 0x50}, call(va, 5, 0x401000), []byte{0x83, 0xc4, 0x04, 0xc3})
	c, ok := Read(code, va, data)
	if !ok || c.Params != 1 || len(c.Args) != 1 || c.Args[0].Kind != ArgParam || c.Args[0].Param != 0 {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
}

func TestWhatIsNotAPlainWrapperIsRefused(t *testing.T) {
	va := uint32(0x404000)
	for name, code := range map[string][]byte{
		"two calls":                              cat(call(va, 0, 0x401000), call(va, 5, 0x401000), []byte{0xc3}),
		"a branch":                               cat([]byte{0x85, 0xc0, 0x74, 0x05}, call(va, 4, 0x401000), []byte{0xc3}),
		"no call":                                {0x33, 0xc0, 0xc3},
		"the caller's frame (an unwind funclet)": cat([]byte{0x8b, 0x45, 0xf0, 0x50}, call(va, 4, 0x401000), []byte{0xc3}),
		"a code address pushed":                  cat([]byte{0x68}, le(0x401000), call(va, 5, 0x401000), []byte{0x59, 0xc3}),
		// push 0x40; push 0x50; mov ecx,0x4a0bb8; call: a member call on a global object, whose this is never pushed
		"this in ecx": cat([]byte{0x6a, 0x40, 0x6a, 0x50, 0xb9}, le(0x4a0bb8), call(va, 9, 0x401000), []byte{0xc3}),
	} {
		if c, ok := Read(code, va, data); ok {
			t.Errorf("%s: read %+v", name, c)
		}
	}
}

func TestCandidatesRenderPlainCallsWithAddressNames(t *testing.T) {
	va := uint32(0x4103c2)
	code := cat([]byte{0x6a, 0x02, 0x68}, le(0x4a2558), call(va, 7, 0x41036e), []byte{0x83, 0xc4, 0x08, 0xc3})
	c, _ := Read(code, va, data)
	cs := Candidates(c, []string{"-3", "-3 -O1"})
	if len(cs) < 4 || cs[0].Flags != "-3" || cs[1].Flags != "-3 -O1" {
		t.Fatalf("candidates = %+v", cs)
	}
	src := cs[0].Render(va, len(code))
	for _, want := range []string{"// 0x004103c2 MATCH flags=-3 size=", "extern int g_004a2558;",
		"extern void fn_0041036e(int*, int);", "void fn_004103c2()", "fn_0041036e(&g_004a2558, 2);"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	seen := map[string]bool{}
	for _, cand := range cs {
		s := cand.Render(va, len(code))
		if seen[s] {
			t.Errorf("a candidate repeats:\n%s", s)
		}
		seen[s] = true
	}
}

func TestAPassThroughFormReturnsTheCallsValue(t *testing.T) {
	va := uint32(0x4332c7)
	code := cat([]byte{0x55, 0x8b, 0xec, 0xff, 0x35}, le(0x4a270c), call(va, 9, 0x416bf5), []byte{0x59, 0x5d, 0xc3})
	c, _ := Read(code, va, data)
	var found bool
	for _, cand := range Candidates(c, []string{"-3"}) {
		if s := cand.Render(va, len(code)); strings.Contains(s, "return fn_00416bf5(g_004a270c);") &&
			strings.Contains(s, "extern int fn_00416bf5(int);") {
			found = true
		}
	}
	if !found {
		t.Error("no form returns the call's value")
	}
}
