package twins

import "testing"

func TestFindPairsAnUnmatchedFunctionWithItsMatchedTwin(t *testing.T) {
	image := map[uint32][]byte{
		0x401000: {0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3}, // matched: call 0x401100
		0x401110: {0xe8, 0x0b, 0x01, 0x00, 0x00, 0xc3}, // unmatched twin: call 0x401220
		0x401300: {0x8b, 0x41, 0x0c, 0xc3},             // unmatched, no twin
	}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	known := []Known{{Address: 0x401000, Size: 6, Source: "src/a.cpp"}}
	todo := []Target{{Address: 0x401110, Size: 6}, {Address: 0x401300, Size: 4}}
	got, err := Find(known, todo, read, inImage)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("proposals = %+v, want one", got)
	}
	p := got[0]
	if p.To != 0x401110 || p.From.Address != 0x401000 || p.Pairs[0x401100] != 0x401220 || len(p.Others) != 0 {
		t.Fatalf("proposal = %+v", p)
	}
}

func TestFindTakesTheLowestAddressAndListsTheOtherTwins(t *testing.T) {
	getter := []byte{0x8b, 0x41, 0x08, 0xc3}
	image := map[uint32][]byte{0x402000: getter, 0x401000: getter, 0x403000: getter}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	known := []Known{{Address: 0x402000, Size: 4, Source: "src/b.cpp"}, {Address: 0x401000, Size: 4, Source: "src/a.cpp"}}
	got, err := Find(known, []Target{{Address: 0x403000, Size: 4}}, read, inImage)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].From.Address != 0x401000 || len(got[0].Others) != 1 || got[0].Others[0] != 0x402000 {
		t.Fatalf("proposals = %+v", got)
	}
	if m := got[0].Matches; len(m) != 2 || m[0].Known.Address != 0x401000 || m[1].Known.Address != 0x402000 || m[1].Pairs == nil {
		t.Fatalf("matches = %+v, want both twins in address order with their pairs", m)
	}
}

func TestFindSkipsATargetThatIsItsOwnTwin(t *testing.T) {
	// The validation run lists matched functions as targets too: a function is never proposed from itself.
	getter := []byte{0x8b, 0x41, 0x08, 0xc3}
	image := map[uint32][]byte{0x401000: getter}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	got, err := Find([]Known{{Address: 0x401000, Size: 4}}, []Target{{Address: 0x401000, Size: 4}}, read, inImage)
	if err != nil || len(got) != 0 {
		t.Fatalf("proposals = %+v err=%v", got, err)
	}
}

func TestFindIgnoresFunctionsOfAnotherSizeOrThatDoNotDecode(t *testing.T) {
	image := map[uint32][]byte{
		0x401000: {0x8b, 0x41, 0x08, 0xc3},
		0x402000: {0x8b, 0x41, 0x08, 0xc3, 0x90},
		0x403000: {0x33, 0xc0, 0xe8, 0x00},
	}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	got, err := Find([]Known{{Address: 0x401000, Size: 4}},
		[]Target{{Address: 0x402000, Size: 5}, {Address: 0x403000, Size: 4}}, read, inImage)
	if err != nil || len(got) != 0 {
		t.Fatalf("proposals = %+v err=%v", got, err)
	}
}

// A function of another program is read from that program, and may sit at the very address of its twin here.
func TestFindReadsADonorFromItsOwnProgram(t *testing.T) {
	getter := []byte{0x8b, 0x41, 0x08, 0xc3}
	read := func(uint32, int) ([]byte, error) { return getter, nil }
	other := func(uint32, int) ([]byte, error) { return getter, nil }
	known := []Known{{Address: 0x401000, Size: 4, Source: "donor/a.cpp", Read: other, Contains: inImage}}
	got, err := Find(known, []Target{{Address: 0x401000, Size: 4}}, read, inImage)
	if err != nil || len(got) != 1 || got[0].From.Source != "donor/a.cpp" {
		t.Fatalf("proposals = %+v err=%v", got, err)
	}
}
