package draft

import (
	"strings"
	"testing"
)

func divisionBody(t *testing.T, code []byte) (string, error) {
	t.Helper()
	fs, err := program(true, map[uint32][]byte{0: code}).Draft(0x401000)
	if err != nil {
		return "", err
	}
	return strings.Join(strings.Fields(fs[0].String()), " "), nil
}

// The sign may be added to the quotient in either order.
func TestTheSignOfADivisionMayBeAddedToEitherSide(t *testing.T) {
	// mov eax,78787879h; imul ecx; sar edx,3; mov eax,edx; shr eax,31; add edx,eax; mov eax,edx; ret
	code := []byte{0xb8, 0x79, 0x78, 0x78, 0x78, 0xf7, 0xe9, 0xc1, 0xfa, 0x03, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xd0,
		0x8b, 0xc2, 0xc3}
	body, err := divisionBody(t, code)
	if err != nil || !strings.Contains(body, "return p1 / 0x11;") {
		t.Errorf("%v %s", err, body)
	}
}

// The operand of the one-operand imul is read: an ecx nobody wrote first is the object of a method.
func TestTheOperandOfAReciprocalMultiplicationIsRead(t *testing.T) {
	code := []byte{0xb8, 0x79, 0x78, 0x78, 0x78, 0xf7, 0xe9, 0xc1, 0xfa, 0x03, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xc2, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "this") && !strings.Contains(body, "p1") {
		t.Errorf("the dividend is no parameter: %s", body)
	}
}

// A multiplication that does not finish as a division is refused, not written as something else.
func TestALongMultiplicationThatIsNoDivisionIsRefused(t *testing.T) {
	for name, code := range map[string][]byte{
		// mov eax,78787879h; imul ecx; mov [410200h],edx; mov eax,1; ret: no shift, no sign, and the half is used
		"a product that stops": {0xb8, 0x79, 0x78, 0x78, 0x78, 0xf7, 0xe9, 0x89, 0x15, 0x00, 0x02, 0x41, 0x00,
			0xb8, 1, 0, 0, 0, 0xc3},
		// mov eax,edx; imul ecx; mov eax,edx; ret: the multiplier is not a constant
		"a multiplier that is no constant": {0x8b, 0xc2, 0xf7, 0xe9, 0x8b, 0xc2, 0xc3},
		// mov eax,12345679h; imul ecx; sar edx,3; mov eax,edx; shr eax,31; add eax,edx; ret: no divisor has this multiplier
		"a multiplier of no divisor": {0xb8, 0x79, 0x56, 0x34, 0x12, 0xf7, 0xe9, 0xc1, 0xfa, 0x03, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f,
			0x03, 0xc2, 0xc3},
		// mov eax,0; imul ecx; sar edx,3; mov eax,edx; shr eax,31; add eax,edx; ret: a zero multiplier divides by nothing
		"a zero multiplier": {0xb8, 0, 0, 0, 0, 0xf7, 0xe9, 0xc1, 0xfa, 0x03, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xc2, 0xc3},
		// mov eax,78787879h; imul ecx; sar edx,31; mov eax,edx; shr eax,31; add eax,edx; ret: a shift of 31 is no division
		"a shift too far": {0xb8, 0x79, 0x78, 0x78, 0x78, 0xf7, 0xe9, 0xc1, 0xfa, 0x1f, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f,
			0x03, 0xc2, 0xc3},
	} {
		body, err := divisionBody(t, code)
		if err == nil {
			t.Errorf("%s: drafted as\n%s", name, body)
		} else if name == "a product that stops" && !strings.Contains(err.Error(), "a long multiplication") {
			t.Errorf("%s: refused for %q", name, err)
		}
	}
}
