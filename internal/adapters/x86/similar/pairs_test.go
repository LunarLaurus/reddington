package similar

import (
	"testing"

	"reddington/internal/adapters/x86/twins"
)

func TestTheAddressesOfARunArePaired(t *testing.T) {
	donor := []Line{{At: 0, Len: 1}, {At: 1, Len: 4}, {At: 5, Len: 3}}
	target := []Line{{At: 0, Len: 4}, {At: 4, Len: 3}}
	got := PairRefs(Run{At: 0, DonorAt: 1, Count: 2}, target, donor,
		[]twins.Ref{{Offset: 2, Len: 2, Target: 0x20}, {Offset: 5, Len: 2, Target: 0x40}},
		[]twins.Ref{{Offset: 0, Len: 1, Target: 9}, {Offset: 3, Len: 2, Target: 0x10}, {Offset: 6, Len: 2, Target: 0x30}})
	if len(got) != 2 || got[0] != [2]uint32{0x10, 0x20} || got[1] != [2]uint32{0x30, 0x40} {
		t.Fatalf("got %v", got)
	}
}
