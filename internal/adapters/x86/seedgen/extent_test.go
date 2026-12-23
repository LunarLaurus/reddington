package seedgen

import "testing"

// An open function carries only its gap, the distance to the next start. The readers take straight-line code, so its
// extent is the bytes up to and including the first ret, read instruction by instruction inside the gap.
func TestTheExtentOfAnOpenFunctionEndsAtItsFirstRet(t *testing.T) {
	for name, tc := range map[string]struct {
		code []byte
		want int
		ok   bool
	}{
		// push ebp; mov ebp,esp; call rel32; pop ebp; ret; then padding and the next function
		"ret, then padding": {[]byte{0x55, 0x8b, 0xec, 0xe8, 1, 2, 3, 4, 0x5d, 0xc3, 0x90, 0x90, 0x55}, 10, true},
		// mov eax,[esp+4]; ret 4
		"ret with a count": {[]byte{0x8b, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00, 0xcc}, 7, true},
		// the ret byte inside an immediate is no ret: mov eax,0xc3c3c3c3; ret
		"c3 inside an operand":      {[]byte{0xb8, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3}, 6, true},
		"no ret in the gap":         {[]byte{0x55, 0x8b, 0xec, 0x5d}, 0, false},
		"cut inside an instruction": {[]byte{0x55, 0xe8, 1, 2}, 0, false},
		"empty":                     {nil, 0, false},
		// test eax,eax; jne +1; ret (an early return); dec eax; ret: the jump lands past the first ret, so the function
		// runs on to the second
		"early return": {[]byte{0x85, 0xc0, 0x75, 0x01, 0xc3, 0x48, 0xc3, 0x90}, 7, true},
		// cmp byte [0x401000],0; jne +5; call rel32; ret: the jump lands on the ret
		"jump to the ret": {[]byte{0x80, 0x3d, 0x00, 0x10, 0x40, 0x00, 0x00, 0x75, 0x05, 0xe8, 1, 2, 3, 4, 0xc3}, 15, true},
		// push esi; jmp rel32: a tail jump ends the code with no ret of its own
		"tail jump": {[]byte{0x56, 0xe9, 1, 2, 3, 4, 0x55, 0xc3}, 0, false},
		// a forward jump past the end of the gap
		"jump out of the gap": {[]byte{0x75, 0x40, 0xc3, 0x90}, 0, false},
	} {
		got, ok := Extent(tc.code)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: Extent = %d, %v; want %d, %v", name, got, ok, tc.want, tc.ok)
		}
	}
}
