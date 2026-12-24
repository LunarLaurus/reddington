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
	} {
		if c, ok := Read(code, va, data); ok {
			t.Errorf("%s: read %+v", name, c)
		}
	}
}

func TestWhySaysWhyAFunctionIsRefused(t *testing.T) {
	va := uint32(0x404000)
	for want, code := range map[string][]byte{
		"a second call":         cat(call(va, 0, 0x401000), call(va, 5, 0x401000), []byte{0xc3}),
		"before the call: test": cat([]byte{0x85, 0xc0, 0x74, 0x05}, call(va, 4, 0x401000), []byte{0xc3}),
		"no call":               {0x33, 0xc0, 0xc3},
		"a load of the caller's frame or a field": cat([]byte{0x8b, 0x45, 0xf0, 0x50}, call(va, 4, 0x401000), []byte{0xc3}),
		"a load of a code address":                cat([]byte{0xb8}, le(0x401000), []byte{0x50}, call(va, 6, 0x401000), []byte{0x59, 0xc3}),
		"an indirect call":                        {0xff, 0x15, 0x00, 0x20, 0x4a, 0x00, 0xc3},
		"after the call: mov to memory":           cat(call(va, 0, 0x401000), []byte{0xa3}, le(0x4a0000), []byte{0xc3}),
		"a value left in a register":              cat([]byte{0xba}, le(0x4a0bb8), call(va, 5, 0x401000), []byte{0xc3}),
		"the function does not end in ret":        call(va, 0, 0x401000),
	} {
		if got := Why(code, va, data); got != want {
			t.Errorf("Why = %q, want %q", got, want)
		}
	}
	if got := Why(cat(call(va, 0, 0x401000), []byte{0xc3}), va, data); got != "" {
		t.Errorf("a wrapper: Why = %q, want none", got)
	}
}

func TestAMemberCallOnAGlobalObjectKeepsItsThis(t *testing.T) {
	// push 0x40; push 0x50; mov ecx,0x4a0bb8; call 0x4152ca; ret
	va := uint32(0x41d788)
	code := cat([]byte{0x6a, 0x40, 0x6a, 0x50, 0xb9}, le(0x4a0bb8), call(va, 9, 0x4152ca), []byte{0xc3})
	c, ok := Read(code, va, data)
	if !ok || c.This == nil || c.This.Kind != ArgAddress || c.This.Address != 0x4a0bb8 || len(c.Args) != 2 {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
	src := Candidates(c, []string{"/O2"})[0].Render(va, len(code))
	for _, want := range []string{"struct S", "void fn_004152ca(int, int);", "extern S g_004a0bb8;",
		"g_004a0bb8.fn_004152ca(80, 64);"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	// Through a global pointer and through a parameter.
	ptr := cat([]byte{0x8b, 0x0d}, le(0x4a0bb8), call(va, 6, 0x4152ca), []byte{0xc3})
	if c, ok := Read(ptr, va, data); !ok || c.This == nil || c.This.Kind != ArgGlobal {
		t.Errorf("this from a global pointer: %+v ok=%v", c, ok)
	} else if src := Candidates(c, []string{"/O2"})[0].Render(va, len(ptr)); !strings.Contains(src, "extern S* g_004a0bb8;") ||
		!strings.Contains(src, "g_004a0bb8->fn_004152ca();") {
		t.Errorf("source:\n%s", src)
	}
	param := cat([]byte{0x8b, 0x4c, 0x24, 0x04}, call(va, 4, 0x4152ca), []byte{0xc3})
	if c, ok := Read(param, va, data); !ok || c.This == nil || c.This.Kind != ArgParam || c.Params != 1 {
		t.Errorf("this from a parameter: %+v ok=%v", c, ok)
	} else if src := Candidates(c, []string{"/O2"})[0].Render(va, len(param)); !strings.Contains(src, "(S* p0)") ||
		!strings.Contains(src, "p0->fn_004152ca();") {
		t.Errorf("source:\n%s", src)
	}
	// A register other than ecx loaded and not pushed is still refused.
	edx := cat([]byte{0xba}, le(0x4a0bb8), call(va, 5, 0x4152ca), []byte{0xc3})
	if c, ok := Read(edx, va, data); ok {
		t.Errorf("a value left in edx was read: %+v", c)
	}
}

func TestACalleeThatPopsItsArgumentsIsStdcall(t *testing.T) {
	// push 0; push 0xa9; call 0x527b24; ret: nothing cleans up after the call, so the callee pops its arguments
	va := uint32(0x46cac0)
	code := cat([]byte{0x6a, 0x00, 0x68}, le(0xa9), call(va, 7, 0x527b24), []byte{0xc3})
	c, ok := Read(code, va, data)
	if !ok || !c.CalleePops {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
	if src := Candidates(c, []string{"/O2"})[0].Render(va, len(code)); !strings.Contains(src,
		"extern void __stdcall fn_00527b24(int, int);") {
		t.Errorf("source:\n%s", src)
	}
	// With the caller's cleanup the callee is the default.
	cdecl := cat([]byte{0x6a, 0x00, 0x68}, le(0xa9), call(va, 7, 0x527b24), []byte{0x83, 0xc4, 0x08, 0xc3})
	if c, ok := Read(cdecl, va, data); !ok || c.CalleePops {
		t.Errorf("a cleaned-up call: %+v ok=%v", c, ok)
	}
}

func TestAPushedCodeAddressIsAFunctionPointer(t *testing.T) {
	// push 0x406aa0; call 0x480150; add esp,4; ret: atexit of the static destructor that follows
	va := uint32(0x406a90)
	code := cat([]byte{0x68}, le(0x406aa0), call(va, 5, 0x480150), []byte{0x83, 0xc4, 0x04, 0xc3})
	c, ok := Read(code, va, data)
	if !ok || len(c.Args) != 1 || c.Args[0] != (Arg{Kind: ArgFunction, Address: 0x406aa0}) {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
	src := Candidates(c, []string{"/O2"})[0].Render(va, len(code))
	for _, want := range []string{"extern void fn_00406aa0();\n", "extern void fn_00480150(void (*)());\n",
		"    fn_00480150(fn_00406aa0);\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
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

// A function that pops its own parameters (ret N) and never touches ecx may be a member that passes its this on to a member it
// calls: ecx is live from entry to the call, so the compiler loads the parameters through eax and edx, as sw_004d13a0 does.
func TestAFunctionThatPopsItsParametersMayBeAMemberPassingThisOn(t *testing.T) {
	va := uint32(0x4d13a0)
	code := cat([]byte{0x8b, 0x44, 0x24, 0x08, 0x8b, 0x54, 0x24, 0x04, 0x6a, 0x3c, 0x50, 0x52}, call(va, 12, 0x4d1185), []byte{0xc2, 0x08, 0x00})
	c, ok := Read(code, va, data)
	if !ok || c.ArgBytes != 8 || !c.CalleePops {
		t.Fatalf("call = %+v ok=%v", c, ok)
	}
	var member string
	for _, cand := range Candidates(c, []string{"/O2"}) {
		if strings.Contains(cand.Form, "member") && !strings.Contains(cand.Form, "returning") {
			member = cand.Render(va, len(code))
		}
	}
	for _, want := range []string{"struct S\n{\n    void fn_004d1185(int, int, int);\n    void fn_004d13a0(int p0, int p1);\n};\n",
		"void S::fn_004d13a0(int p0, int p1)\n{\n    fn_004d1185(p0, p1, 60);\n}\n"} {
		if !strings.Contains(member, want) {
			t.Errorf("the member form lacks %q:\n%s", want, member)
		}
	}
	if strings.Count(member, "struct S") != 1 {
		t.Errorf("the member form declares struct S more than once:\n%s", member)
	}
	if strings.Contains(member, "extern") {
		t.Errorf("the member form declares an extern callee:\n%s", member)
	}
	// A function with nothing to pop has no such form: the callee cleans nothing and ecx is not kept.
	plain := cat([]byte{0x6a, 0x00, 0x68}, le(0xa9), call(va, 7, 0x527b24), []byte{0xc3})
	pc, _ := Read(plain, va, data)
	for _, cand := range Candidates(pc, []string{"/O2"}) {
		if strings.Contains(cand.Form, "member") {
			t.Errorf("a member form for a call with no parameters: %q", cand.Form)
		}
	}
}
