package lift

import (
	"strings"
	"testing"
)

func TestOnlyBorlandKeepsADeadJump(t *testing.T) {
	// push ebp; mov ebp,esp; xor eax,eax; jmp +0; pop ebp; ret
	code := []byte{0x55, 0x8b, 0xec, 0x31, 0xc0, 0xeb, 0x00, 0x5d, 0xc3}
	for profile, want := range map[string]bool{"borland-4.02": true, "msc-6.0-386": false, "": false} {
		sources, err := Sources(code, 0x401000, fake{}, DialectFor(profile))
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, s := range sources {
			got = got || strings.Contains(s.Text, "goto e")
		}
		if got != want {
			t.Errorf("%q: dead jump %v, want %v", profile, got, want)
		}
	}
}
