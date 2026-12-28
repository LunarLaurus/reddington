package x86gate

import (
	"testing"

	"reddington/internal/adapters/x86/ctors"
)

// A source can hold a second function that is also a seed of its own. A round's list names each function once, so the
// second to ask for an address is left out of the round.
func TestARoundNamesEachFunctionOnce(t *testing.T) {
	used := map[uint32]bool{}
	if !claim(used, 0x1000, []ctors.Header{{Address: 0x1040, Size: 16}}) {
		t.Fatal("the first source was refused")
	}
	if claim(used, 0x1040, nil) {
		t.Error("a function that a source of the round already holds was listed again")
	}
	if claim(used, 0x2000, []ctors.Header{{Address: 0x1040, Size: 16}}) {
		t.Error("a source was taken whose extra function is already listed")
	}
	if !claim(used, 0x2000, nil) {
		t.Error("a refused source left its own address claimed")
	}
}
