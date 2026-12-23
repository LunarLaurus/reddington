package similar

import "testing"

func inImage(va uint32) bool { return va >= 0x400000 && va < 0x500000 }

func TestTokensSplitsByInstructionAndMasksAddresses(t *testing.T) {
	// mov eax,[ecx+8]; call 0x401100; ret
	code := []byte{0x8b, 0x41, 0x08, 0xe8, 0xf8, 0x00, 0x00, 0x00, 0xc3}
	toks, ok := Tokens(code, 0x401000, inImage)
	if !ok || len(toks) != 3 {
		t.Fatalf("tokens = %q ok=%v", toks, ok)
	}
	other := []byte{0x8b, 0x41, 0x08, 0xe8, 0x00, 0x01, 0x00, 0x00, 0xc3} // the same, calling elsewhere
	toks2, _ := Tokens(other, 0x401000, inImage)
	if toks[1] != toks2[1] {
		t.Fatalf("the call's target was not masked: %q %q", toks[1], toks2[1])
	}
	field := []byte{0x8b, 0x41, 0x0c, 0xe8, 0xf8, 0x00, 0x00, 0x00, 0xc3}
	toks3, _ := Tokens(field, 0x401000, inImage)
	if toks[0] == toks3[0] {
		t.Fatal("a different field offset gave the same token")
	}
}

func TestDistanceIsTheEditDistance(t *testing.T) {
	cases := []struct {
		a, b []string
		want int
	}{
		{nil, nil, 0},
		{[]string{"a"}, nil, 1},
		{[]string{"a", "b", "c"}, []string{"a", "b", "c"}, 0},
		{[]string{"a", "b", "c"}, []string{"a", "x", "c"}, 1},
		{[]string{"a", "b", "c", "d"}, []string{"a", "c", "d"}, 1},
		{[]string{"k", "i", "t", "t", "e", "n"}, []string{"s", "i", "t", "t", "i", "n", "g"}, 3},
	}
	for _, c := range cases {
		if got := Distance(c.a, c.b); got != c.want {
			t.Errorf("Distance(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestLongestRunFindsTheLongestCommonStretch(t *testing.T) {
	a := []string{"p", "q", "a", "b", "c", "r"}
	b := []string{"a", "b", "c", "x", "p", "q"}
	if n, at := LongestRun(a, b); n != 3 || at != 2 {
		t.Fatalf("LongestRun = %d at %d, want 3 at 2", n, at)
	}
	if n, _ := LongestRun(a, nil); n != 0 {
		t.Fatalf("against nothing: %d", n)
	}
}

func TestRankPutsTheClosestMatchedFunctionFirst(t *testing.T) {
	image := map[uint32][]byte{
		// target: mov eax,[ecx+8]; add eax,1; ret
		0x401000: {0x8b, 0x41, 0x08, 0x83, 0xc0, 0x01, 0xc3},
		// close: mov eax,[ecx+8]; add eax,2; ret (one instruction differs)
		0x402000: {0x8b, 0x41, 0x08, 0x83, 0xc0, 0x02, 0xc3},
		// far: xor eax,eax; ret
		0x403000: {0x33, 0xc0, 0xc3},
	}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	known := []Func{{Address: 0x403000, Size: 3}, {Address: 0x402000, Size: 7}}
	got, err := Rank([]Func{{Address: 0x401000, Size: 7}}, known, read, inImage, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Neighbours) != 2 {
		t.Fatalf("got %+v", got)
	}
	best := got[0].Neighbours[0]
	// The middle instruction differs, so the longest shared stretch is one instruction.
	if best.Address != 0x402000 || best.Distance != 1 || best.Run != 1 || best.Score <= got[0].Neighbours[1].Score {
		t.Fatalf("neighbours = %+v", got[0].Neighbours)
	}
}

func TestRankKeepsAtMostTheAskedNumberAndNeverTheTargetItself(t *testing.T) {
	ret := []byte{0xc3}
	image := map[uint32][]byte{0x401000: ret, 0x402000: ret, 0x403000: ret, 0x404000: ret}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	known := []Func{{Address: 0x401000, Size: 1}, {Address: 0x402000, Size: 1}, {Address: 0x403000, Size: 1},
		{Address: 0x404000, Size: 1}}
	got, err := Rank([]Func{{Address: 0x401000, Size: 1}}, known, read, inImage, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n := got[0].Neighbours; len(n) != 2 || n[0].Address == 0x401000 || n[1].Address == 0x401000 {
		t.Fatalf("neighbours = %+v", n)
	}
	// Equal scores are ordered by address.
	if got[0].Neighbours[0].Address != 0x402000 {
		t.Fatalf("ties not by address: %+v", got[0].Neighbours)
	}
}
