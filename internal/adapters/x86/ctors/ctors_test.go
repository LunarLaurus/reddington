package ctors

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/wrappers"
)

// data says where an address lies: data from 0x4a0000 to 0x4b0000, code from 0x400000 to 0x4a0000 here.
func data(va uint32) wrappers.Where {
	switch {
	case va >= 0x4a0000 && va < 0x4b0000:
		return wrappers.InData
	case va >= 0x400000 && va < 0x4a0000:
		return wrappers.InCode
	}
	return wrappers.Outside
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

var (
	prologue = []byte{0x56, 0x8b, 0xf1}       // push esi; mov esi,ecx
	epilogue = []byte{0x8b, 0xc6, 0x5e, 0xc3} // mov eax,esi; pop esi; ret
)

func TestADerivedConstructorCallsItsBaseAndSetsItsTable(t *testing.T) {
	// push esi; mov esi,ecx; call 0x4083a0; mov dword [esi],0x4a1fe0; mov eax,esi; pop esi; ret
	va := uint32(0x408b30)
	code := cat(prologue, call(va, 3, 0x4083a0), []byte{0xc7, 0x06}, le(0x4a1fe0), epilogue)
	c, why := Read(code, va, data)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if c.Target != 0x4083a0 || c.Params != 0 || len(c.Args) != 0 || len(c.Stores) != 1 ||
		c.Stores[0] != (Store{Offset: 0, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgAddress, Address: 0x4a1fe0}}) {
		t.Fatalf("ctor = %+v", c)
	}
	src := Candidates(c, []string{"/O2"})[0].Render(va, len(code))
	for _, want := range []string{"// 0x00408b30 MATCH flags=/O2 size=18\n", "extern int g_004a1fe0;", "struct S\n{\n",
		"    int* f_00;\n", "    void fn_004083a0();\n", "    S* fn_00408b30();\n", "S* S::fn_00408b30()\n{\n",
		"    fn_004083a0();\n    f_00 = &g_004a1fe0;\n    return this;\n}"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
}

func TestAParameterPassedToTheBaseAndAFieldCleared(t *testing.T) {
	// mov eax,[esp+4]; push esi; mov esi,ecx; push eax; call; mov dword [esi],table; mov dword [esi+8],0;
	// mov eax,esi; pop esi; ret 4
	va := uint32(0x40f980)
	code := cat([]byte{0x8b, 0x44, 0x24, 0x04}, prologue, []byte{0x50}, call(va, 8, 0x401000),
		[]byte{0xc7, 0x06}, le(0x4a2000), []byte{0xc7, 0x46, 0x08}, le(0), []byte{0x8b, 0xc6, 0x5e, 0xc2, 0x04, 0x00})
	c, why := Read(code, va, data)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if c.Params != 1 || len(c.Args) != 1 || c.Args[0].Kind != wrappers.ArgParam || c.Args[0].Param != 0 ||
		len(c.Stores) != 2 || c.Stores[1] != (Store{Offset: 8, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgConst}}) {
		t.Fatalf("ctor = %+v", c)
	}
	src := Candidates(c, []string{"/O2"})[0].Render(va, len(code))
	for _, want := range []string{"    int* f_00;\n    char pad_04[4];\n    int f_08;\n", "    void fn_00401000(int);\n",
		"S* S::fn_0040f980(int p0)\n{\n    fn_00401000(p0);\n    f_00 = &g_004a2000;\n    f_08 = 0;\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
}

func TestAParameterStoredAfterTheCall(t *testing.T) {
	// push esi; mov esi,ecx; call; mov eax,[esp+8]; mov [esi+4],eax; mov byte [esi+8],1; mov eax,esi; pop esi; ret 4
	va := uint32(0x410000)
	code := cat(prologue, call(va, 3, 0x401000), []byte{0x8b, 0x44, 0x24, 0x08, 0x89, 0x46, 0x04, 0xc6, 0x46, 0x08, 0x01},
		[]byte{0x8b, 0xc6, 0x5e, 0xc2, 0x04, 0x00})
	c, why := Read(code, va, data)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if c.Params != 1 || len(c.Stores) != 2 ||
		c.Stores[0] != (Store{Offset: 4, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgParam, Param: 0}}) ||
		c.Stores[1] != (Store{Offset: 8, Width: 1, Value: wrappers.Arg{Kind: wrappers.ArgConst, Value: 1}}) {
		t.Fatalf("ctor = %+v", c)
	}
	src := Candidates(c, []string{"/O2"})[0].Render(va, len(code))
	for _, want := range []string{"    char pad_00[4];\n    int f_04;\n    char f_08;\n", "    f_04 = p0;\n    f_08 = 1;\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
}

func TestASecondFormSetsTheFieldsInTheirOrder(t *testing.T) {
	c := Ctor{Target: 0x401000, Params: 2, Stores: []Store{
		{Offset: 8, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgParam, Param: 1}},
		{Offset: 4, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgParam, Param: 0}},
	}}
	cands := Candidates(c, []string{"/O2"})
	if len(cands) != 2 || cands[1].Form != "member returning this with the fields in order" {
		t.Fatalf("candidates = %+v", cands)
	}
	if src := cands[1].Render(0x402000, 20); !strings.Contains(src, "    f_04 = p0;\n    f_08 = p1;\n") {
		t.Errorf("source:\n%s", src)
	}
	// Stores already in offset order give no separate offset-order form: the code's order, then the swap of the two
	// parameter stores, each under both switch sets.
	c.Stores[0], c.Stores[1] = c.Stores[1], c.Stores[0]
	if n := len(Candidates(c, []string{"/O1", "/O2"})); n != 4 {
		t.Errorf("%d candidates for fields already in order under two switch sets, want 4", n)
	}
}

func TestTheParameterStoresArePermuted(t *testing.T) {
	// 0x00409590's shape: stores of p1, p3, p2, then two tables.
	param := func(off, p int) Store {
		return Store{Offset: off, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgParam, Param: p}}
	}
	table := func(off int, a uint32) Store {
		return Store{Offset: off, Width: 4, Value: wrappers.Arg{Kind: wrappers.ArgAddress, Address: a}}
	}
	c := Ctor{Target: 0x43eda0, Params: 4, Args: []wrappers.Arg{{Kind: wrappers.ArgParam}},
		Stores: []Store{param(0x1c, 1), param(0x24, 3), param(0x20, 2), table(0, 0x4a20f8), table(4, 0x4a20f0)}}
	cands := Candidates(c, []string{"/O2"})
	bodies := map[string]bool{}
	want := "    f_1c = p1;\n    f_20 = p2;\n    f_24 = p3;\n    f_00 = &g_004a20f8;\n    f_04 = &g_004a20f0;\n"
	found := false
	for _, cand := range cands {
		src := cand.Render(0x409590, 49)
		_, body, ok := strings.Cut(src, "    fn_0043eda0(p0);\n")
		if !ok {
			t.Fatalf("form %q has no base call:\n%s", cand.Form, src)
		}
		if bodies[body] {
			t.Errorf("form %q repeats an earlier body", cand.Form)
		}
		bodies[body] = true
		found = found || strings.Contains(body, want)
	}
	// code order, offset order, and the other five orders of the three parameter stores in their places
	if len(cands) != 7 || !found {
		t.Errorf("%d candidates, members in parameter order found: %v", len(cands), found)
	}
	if cands[0].Form != "member returning this" || !strings.HasPrefix(cands[2].Form, "member returning this with the stores in order ") {
		t.Errorf("forms %q, %q", cands[0].Form, cands[2].Form)
	}
	// Many parameter stores are capped.
	var many []Store
	for i := 0; i < 7; i++ {
		many = append(many, param(4+4*i, 6-i))
	}
	if n := len(Candidates(Ctor{Params: 7, Stores: many}, []string{"/O2"})); n > maxOrders+2 {
		t.Errorf("%d candidates for seven parameter stores, want at most %d", n, maxOrders+2)
	}
}

func TestFieldsClearedThroughAZeroedRegister(t *testing.T) {
	// push esi; mov esi,ecx; call; xor eax,eax; mov dword [esi],table; mov [esi+4],eax; mov [esi+8],eax; mov eax,esi; ...
	va := uint32(0x47bd60)
	code := cat(prologue, call(va, 3, 0x401000), []byte{0x33, 0xc0, 0xc7, 0x06}, le(0x4a2000),
		[]byte{0x89, 0x46, 0x04, 0x89, 0x46, 0x08}, epilogue)
	c, why := Read(code, va, data)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	zero := wrappers.Arg{Kind: wrappers.ArgConst}
	if len(c.Stores) != 3 || c.Stores[1] != (Store{Offset: 4, Width: 4, Value: zero}) ||
		c.Stores[2] != (Store{Offset: 8, Width: 4, Value: zero}) {
		t.Fatalf("ctor = %+v", c)
	}
}

func TestEcxCarriesAnArgumentAndThisIsPutBack(t *testing.T) {
	// mov eax,[esp+4]; push esi; mov esi,ecx; mov ecx,[esp+0xc]; push eax; push ecx; mov ecx,esi; call; ... ret 8
	va := uint32(0x41fa50)
	code := cat([]byte{0x8b, 0x44, 0x24, 0x04}, prologue, []byte{0x8b, 0x4c, 0x24, 0x0c, 0x50, 0x51, 0x8b, 0xce},
		call(va, 15, 0x401000), []byte{0xc7, 0x06}, le(0x4a2000), []byte{0x8b, 0xc6, 0x5e, 0xc2, 0x08, 0x00})
	c, why := Read(code, va, data)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if c.Params != 2 || len(c.Args) != 2 || c.Args[0].Param != 1 || c.Args[1].Param != 0 {
		t.Fatalf("ctor = %+v", c)
	}
	// Without mov ecx,esi the call is not on this.
	lost := cat([]byte{0x8b, 0x44, 0x24, 0x04}, prologue, []byte{0x8b, 0x4c, 0x24, 0x0c, 0x50, 0x51},
		call(va, 13, 0x401000), []byte{0xc7, 0x06}, le(0x4a2000), []byte{0x8b, 0xc6, 0x5e, 0xc2, 0x08, 0x00})
	if c, why := Read(lost, va, data); why == "" {
		t.Errorf("a call with ecx not this was read: %+v", c)
	}
}

func TestWhatIsNotADerivedConstructorIsRefused(t *testing.T) {
	va := uint32(0x404000)
	for name, code := range map[string][]byte{
		"no prologue":       cat(call(va, 0, 0x401000), epilogue),
		"this changed":      cat(prologue, []byte{0x8b, 0x4e, 0x04}, call(va, 6, 0x401000), epilogue),
		"two calls":         cat(prologue, call(va, 3, 0x401000), call(va, 8, 0x401000), epilogue),
		"a branch":          cat(prologue, []byte{0x85, 0xc0, 0x74, 0x00}, call(va, 7, 0x401000), epilogue),
		"no call":           cat(prologue, []byte{0xc7, 0x06}, le(0x4a1fe0), epilogue),
		"this not returned": cat(prologue, call(va, 3, 0x401000), []byte{0x5e, 0xc3}),
		"a field twice":     cat(prologue, call(va, 3, 0x401000), []byte{0xc7, 0x06}, le(1), []byte{0xc7, 0x06}, le(2), epilogue),
	} {
		if c, why := Read(code, va, data); why == "" {
			t.Errorf("%s: read %+v", name, c)
		}
	}
}
