package lift

import (
	"strings"
	"testing"
)

type fake struct{ pops map[uint32]int }

func (fake) Code(va uint32) bool { return va >= 0x401000 && va < 0x402000 }
func (fake) Data(va uint32) bool { return va >= 0x500000 && va < 0x501000 }
func (f fake) CalleePop(va uint32) (int, bool) {
	n, ok := f.pops[va]
	return n, ok
}

func lifted(t *testing.T, code []byte, opt Options) string {
	t.Helper()
	opt.Dialect = DialectFor("borland")
	src, err := Lift(code, 0x401000, fake{pops: map[uint32]int{0x401100: 4}}, opt)
	if err != nil {
		t.Fatal(err)
	}
	return src.Text
}

func want(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("no %q in:\n%s", p, text)
		}
	}
}

func TestAStdcallCallIsReturned(t *testing.T) {
	// push ebp; mov ebp,esp; push dword [ebp+8]; call 0x401100; leave; ret 4
	code := []byte{0x55, 0x8b, 0xec, 0xff, 0x75, 0x08, 0xe8, 0xf5, 0x00, 0x00, 0x00, 0xc9, 0xc2, 0x04, 0x00}
	want(t, lifted(t, code, Options{}), "extern int __stdcall fn_00401100(int);", "int __stdcall fn_00401000(int a0)",
		"return fn_00401100(a0);")
}

func TestABranchAndAGlobal(t *testing.T) {
	// cmp dword [0x500010],0; je +5; mov eax,1; ret
	code := []byte{0x83, 0x3d, 0x10, 0x00, 0x50, 0x00, 0x00, 0x74, 0x05, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3}
	want(t, lifted(t, code, Options{}), "extern int g_00500010;", "if (g_00500010 == 0) goto Le;", "return 1;", "Le:;")
}

func TestAByteComparedWithAConstantStaysAByte(t *testing.T) {
	// push ebp; mov ebp,esp; cmp byte [ebp+8],9; je +0; leave; ret
	code := []byte{0x55, 0x8b, 0xec, 0x80, 0x7d, 0x08, 0x09, 0x74, 0x00, 0xc9, 0xc3}
	want(t, lifted(t, code, Options{Narrow: true, Void: true}), "void __cdecl fn_00401000(char a0)", "a0 == (char)9")
}

func TestAResultReadTwiceIsKept(t *testing.T) {
	// call 0x401200; mov [0x500000],eax; push eax; push eax; call 0x401300; pop ecx; pop ecx; ret
	code := []byte{0xe8, 0xfb, 0x01, 0x00, 0x00, 0x50, 0x50, 0xe8, 0xf4, 0x02, 0x00, 0x00, 0x59, 0x59, 0xc3}
	want(t, lifted(t, code, Options{}), "int t1;", "t1 = fn_00401200();", "fn_00401300(t1, t1)")
}

func TestWhatCannotBeFollowedIsRefused(t *testing.T) {
	for name, code := range map[string][]byte{
		"no return":          {0x90},
		"a jump outward":     {0xeb, 0x40, 0xc3},
		"an unknown value":   {0x89, 0x01, 0xc3},       // mov [ecx],eax
		"ebp without frame":  {0x8b, 0x45, 0x08, 0xc3}, // mov eax,[ebp+8]
		"a string operation": {0xf3, 0xa5, 0xc3},
	} {
		if src, err := Lift(code, 0x401000, fake{}, Options{}); err == nil {
			t.Errorf("%s: lifted:\n%s", name, src.Text)
		}
	}
}

func TestAHugeFrameDisplacementRefusesTheFunctionInsteadOfSizingTheParameterList(t *testing.T) {
	// push ebp; mov ebp,esp; mov [ebp+0x22d71be2],bl; ret
	code := []byte{0x55, 0x8b, 0xec, 0x88, 0x9d, 0xe2, 0x1b, 0xd7, 0x22, 0xc3}
	out, err := Sources(code, 0x401000, fake{}, DialectFor("borland"))
	if err == nil || len(out) != 0 {
		t.Fatalf("Sources = %d candidates, err = %v; want a refusal", len(out), err)
	}
}

func TestAReturnThatPopsAHugeFrameRefusesTheFunction(t *testing.T) {
	for name, code := range map[string][]byte{
		"ret 0x104":  {0xc2, 0x04, 0x01}, // 65 parameters
		"ret 0xfffc": {0xc2, 0xfc, 0xff}, // 16383 parameters
	} {
		if out, err := Sources(code, 0x401000, fake{}, DialectFor("borland")); err == nil || len(out) != 0 {
			t.Errorf("%s: Sources = %d candidates, err = %v; want a refusal", name, len(out), err)
		}
	}
	// ret 0x100 pops exactly 64 parameters, the most a function may take.
	if _, err := Sources([]byte{0xc2, 0x00, 0x01}, 0x401000, fake{}, DialectFor("borland")); err != nil {
		t.Errorf("ret 0x100: %v", err)
	}
}

func TestSourcesAreDistinct(t *testing.T) {
	code := []byte{0x33, 0xc0, 0xc3} // xor eax,eax; ret
	out, err := Sources(code, 0x401000, fake{}, DialectFor("borland"))
	if err != nil || len(out) != 2 { // returning 0, or returning nothing
		t.Fatalf("%d sources, %v", len(out), err)
	}
}

// A jump to the epilogue once wrote the pending call as a statement and again as the value returned, then added a bare
// return that a C++ compiler rejects in a function with a value.
func TestACallBeforeAJumpToTheEpilogueIsMadeOnce(t *testing.T) {
	// push ebp; mov ebp,esp; push dword [ebp+8]; call 0x401100; jmp +0; leave; ret 4
	code := []byte{0x55, 0x8b, 0xec, 0xff, 0x75, 0x08, 0xe8, 0xf5, 0x00, 0x00, 0x00, 0xeb, 0x00, 0xc9, 0xc2, 0x04, 0x00}
	text := lifted(t, code, Options{})
	want(t, text, "return fn_00401100(a0); goto eb; eb:;")
	if n := strings.Count(text, "fn_00401100(a0)"); n != 1 || strings.Contains(text, "return;") {
		t.Errorf("the call is made %d times:\n%s", n, text)
	}
}

// A callee given different numbers of arguments is varargs: two fixed prototypes would not compile.
func TestACalleeWithTwoArgumentCountsIsDeclaredVarargs(t *testing.T) {
	// push 1; call 0x401300; pop ecx; push 2; push 1; call 0x401300; add esp,8; ret
	code := []byte{0x6a, 0x01, 0xe8, 0xf9, 0x02, 0x00, 0x00, 0x59, 0x6a, 0x02, 0x6a, 0x01, 0xe8, 0xef, 0x02, 0x00, 0x00, 0x83, 0xc4, 0x08, 0xc3}
	want(t, lifted(t, code, Options{Void: true}), "extern int __cdecl fn_00401300(...);", "fn_00401300(1);", "fn_00401300(1, 2);")
}

// Borland leaves a jump to the next instruction for a return with dead code behind it; a bare return loses the jump.
func TestAJumpToTheNextInstructionKeepsItsDeadCode(t *testing.T) {
	// push ebp; mov ebp,esp; xor eax,eax; jmp +0; pop ebp; ret
	code := []byte{0x55, 0x8b, 0xec, 0x31, 0xc0, 0xeb, 0x00, 0x5d, 0xc3}
	want(t, lifted(t, code, Options{}), "return 0; goto e5; e5:;")
}
