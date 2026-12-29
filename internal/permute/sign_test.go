package permute

import "testing"

func TestLongsAndTheSystemTypeNamesHaveAnotherSign(t *testing.T) {
	for in, want := range map[string]string{
		"long": "unsigned long", "unsigned long": "long", "DWORD": "long", "LONG": "unsigned long",
		"WORD": "int", "UINT": "int", "BYTE": "char", "int": "unsigned int",
	} {
		if !plain(in) {
			t.Errorf("%s is not taken as a plain type", in)
		}
		if got := otherSign(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
