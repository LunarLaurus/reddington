package draft

import (
	"strings"
	"testing"
)

// Each push ecx at the top of a function that makes room for a local is counted, not only the first.
func TestEveryPushOfECXThatMakesRoomIsALocal(t *testing.T) {
	// push ecx; push ecx; mov eax,[esp+12]; mov [esp],eax; mov [esp+4],eax; mov eax,[esp+4]; pop ecx; pop ecx; ret
	code := []byte{0x51, 0x51, 0x8b, 0x44, 0x24, 0x0c, 0x89, 0x04, 0x24, 0x89, 0x44, 0x24, 0x04, 0x8b, 0x44, 0x24, 0x04, 0x59, 0x59, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	for _, want := range []string{"int v0; int v1;", "v0 = p1;", "v1 = p1;", "return v1;"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in %s", want, body)
		}
	}
}

// After push ebp; mov ebp,esp the pushes of ecx make room for locals too, whatever ecx holds.
func TestPushesOfECXAfterTheFrameMakeRoomForLocals(t *testing.T) {
	// push ebp; mov ebp,esp; push ecx; push ecx; mov eax,[ebp+8]; mov [ebp-4],eax; mov [ebp-8],eax; mov eax,[ebp-8]; leave; ret
	code := []byte{0x55, 0x8b, 0xec, 0x51, 0x51, 0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0x89, 0x45, 0xf8, 0x8b, 0x45, 0xf8, 0xc9, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	for _, want := range []string{"int v0; int v1;", "return v1;"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in %s", want, body)
		}
	}
}

// An incoming ecx pushed straight before a call is an argument of the call: the draft passes the object on.
func TestAnIncomingECXPushedBeforeACallIsHandedOn(t *testing.T) {
	// push ecx; call f; pop ecx; ret
	code := join2([]byte{0x51}, call(0x401001, 0x401040), []byte{0x59, 0xc3})
	head, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}}))
	if !strings.Contains(body, "fn_00401040(this)") || !strings.Contains(head, "int fn_00401040(S1 *);") {
		t.Errorf("%s\n%s", head, body)
	}
}

// With /O1 each pop ecx behind a call takes one argument off the stack.
func TestEachPopOfECXBehindACallTakesOneArgument(t *testing.T) {
	// push 7; push ecx; call f; pop ecx; pop ecx; ret
	code := join2([]byte{0x6a, 0x07, 0x51}, call(0x401003, 0x401040), []byte{0x59, 0x59, 0xc3})
	head, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3}}))
	if !strings.Contains(body, "fn_00401040(this, 7)") || !strings.Contains(head, "int fn_00401040(S1 *, int);") {
		t.Errorf("%s\n%s", head, body)
	}
}

// The address of a parameter is an int; a method call on it names the class first, or the draft does not read back.
func TestAMethodCalledOnTheAddressOfAParameterIsCastToTheClass(t *testing.T) {
	// lea ecx,[esp+4]; call f; ret
	code := join2([]byte{0x8d, 0x4c, 0x24, 0x04}, call(0x401004, 0x401040), []byte{0xc3})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0x8b, 0x41, 0x04, 0xc3}}))
	if !strings.Contains(body, "((S1 *)(int)&p1)->fn_00401040()") {
		t.Errorf("%s", body)
	}
}

// A one-operand IMUL whose high half nobody reads is an ordinary int product, not a long multiplication.
func TestASignedProductWhoseHighHalfIsDroppedIsAnIntProduct(t *testing.T) {
	// mov eax,[esp+4]; imul dword [esp+8]; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0xf7, 0x6c, 0x24, 0x08, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "return p1 * p2;") {
		t.Errorf("%s", body)
	}
}

// When the high half is read the product is long, which this does not read: the division by a constant does so.
func TestAProductWhoseHighHalfIsReadIsStillRefused(t *testing.T) {
	// mov eax,[esp+4]; imul dword [esp+8]; mov eax,edx; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0xf7, 0x6c, 0x24, 0x08, 0x8b, 0xc2, 0xc3}
	if _, err := program(false, map[uint32][]byte{0: code}).Draft(0x401000); err == nil {
		t.Error("a long product was read as an int product")
	}
}
