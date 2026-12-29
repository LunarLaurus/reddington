package gate

import "testing"

func TestFirstHeaderReadsTheFirstLineOnly(t *testing.T) {
	cases := map[string]struct {
		source  string
		address uint32
		state   string
		ok      bool
	}{
		"open":              {"// 0x00401000 OPEN flags=-3 size=10\nint f();\n", 0x401000, "OPEN", true},
		"match":             {"// 0x00401000 MATCH flags=-3 size=10\nint f();\n", 0x401000, "MATCH", true},
		"leading blank":     {"\n\n// 0x00401000 OPEN size=4\nint f();\n", 0x401000, "OPEN", true},
		"sixteen bit":       {"// 2:59cc OPEN size=4\nint f();\n", 2<<16 | 0x59cc, "OPEN", true},
		"later header":      {"// a note\n// 0x00401000 OPEN size=4\n", 0, "", false},
		"code first":        {"int f();\n// 0x00401000 OPEN size=4\n", 0, "", false},
		"no state":          {"// 0x00401000 size=4\n", 0, "", false},
		"another state":     {"// 0x00401000 NONMATCH size=4\n", 0, "", false},
		"empty":             {"", 0, "", false},
		"second is ignored": {"// 0x00401000 OPEN size=4\n// 0x00402000 MATCH size=4\n", 0x401000, "OPEN", true},
	}
	for name, c := range cases {
		address, state, ok := FirstHeader([]byte(c.source))
		if address != c.address || state != c.state || ok != c.ok {
			t.Errorf("%s: got 0x%x %q %v, want 0x%x %q %v", name, address, state, ok, c.address, c.state, c.ok)
		}
	}
}

func TestHeaderSizeIgnoresTheDistanceLineOfAMeasurement(t *testing.T) {
	distance := "// DISTANCE order=1 size=0 slots=0 regs_local=0 regs_eval=0 bytes=3\n"
	size, found, err := HeaderSize([]byte("// 0x00401000 OPEN flags=-3 size=10\n// OPEN: words\n" + distance + "int f();\n"))
	if err != nil || !found || size != 10 {
		t.Fatalf("size %d, found %v, err %v", size, found, err)
	}
	// The measurement declares nothing: a header with no size= of its own has none.
	if _, found, err := HeaderSize([]byte("// 0x00401000 OPEN flags=-3\n" + distance + "int f();\n")); found || err != nil {
		t.Fatalf("found %v, err %v", found, err)
	}
	// A size= on any other header line still counts, and still may not be given twice.
	if _, _, err := HeaderSize([]byte("// 0x00401000 OPEN size=10\n// note size=11\n" + distance + "int f();\n")); err == nil {
		t.Fatal("two declared sizes were accepted")
	}
}

func TestNearerIsStrictAndReadsTheFieldsInOrder(t *testing.T) {
	base := Distance{Order: 2, Size: 1, Slots: 1, RegsLocal: 1, RegsEval: 1, Bytes: 9}
	if base.Nearer(base) {
		t.Error("a distance is not nearer than itself")
	}
	if !(Distance{Order: 1, Bytes: 500}).Nearer(Distance{Order: 2}) {
		t.Error("an earlier field outweighs every later one")
	}
	if (Distance{Order: 2, Bytes: 1}).Nearer(Distance{Order: 1, Bytes: 500}) {
		t.Error("a later field never outweighs an earlier one")
	}
	if !(Distance{Bytes: 3}).Nearer(Distance{Bytes: 4}) || (Distance{Bytes: 4}).Nearer(Distance{Bytes: 3}) {
		t.Error("the last field breaks a tie")
	}
	// Packed caps each field at 1023 and cannot tell these apart; Nearer can.
	if !(Distance{Bytes: 2000}).Nearer(Distance{Bytes: 3000}) {
		t.Error("distances past the cap of Packed must still be ordered")
	}
}
