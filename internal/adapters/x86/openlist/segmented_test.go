package openlist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seg(s, o uint32) uint32 { return s<<16 | o }

func TestBuildBoundsEachGapBySegmentAndNeverAcrossOne(t *testing.T) {
	o := Options{
		Prefix: "sa",
		Starts: []Start{
			{Address: seg(1, 0x10), Program: true, Segmented: true},
			{Address: seg(1, 0x40), Program: true, Segmented: true},
			{Address: seg(2, 0x00), Program: true, Segmented: true},
			{Address: seg(2, 0x30), Program: false, Segmented: true},
		},
		SegmentEnds: map[uint32]uint32{1: 0x60, 2: 0x50},
		Matched:     map[uint32]bool{seg(2, 0x00): true},
	}
	got, err := Build(o)
	if err != nil {
		t.Fatal(err)
	}
	// 1:0010 runs to 1:0040 (0x30), 1:0040 to the end of segment 1 (0x20). Segment 2's start is matched.
	if len(got) != 2 || got[0].Address != seg(1, 0x10) || got[0].Gap != 0x30 || got[1].Address != seg(1, 0x40) ||
		got[1].Gap != 0x20 {
		t.Fatalf("entries = %+v", got)
	}
}

func TestBuildRefusesASegmentedStartWithoutTheSegmentLengths(t *testing.T) {
	o := Options{Prefix: "sa", Starts: []Start{{Address: seg(1, 0x10), Program: true, Segmented: true}}}
	if _, err := Build(o); err == nil || !strings.Contains(err.Error(), "segment") {
		t.Fatalf("err = %v, want one that asks for the segment lengths", err)
	}
	o.SegmentEnds = map[uint32]uint32{2: 0x40}
	if _, err := Build(o); err == nil || !strings.Contains(err.Error(), "segment 1") {
		t.Fatalf("err = %v, want one that names segment 1", err)
	}
}

func TestGenerateWritesSegmentedAddressesCSourcesAndSymbolNames(t *testing.T) {
	o := Options{
		Prefix:      "sa",
		SourceDir:   "src/simantw",
		Starts:      []Start{{Address: seg(1, 0x552a), Program: true, Segmented: true}, {Address: seg(1, 0x5560), Program: true, Segmented: true}},
		SegmentEnds: map[uint32]uint32{1: 0x5600},
		Names:       map[uint32]string{seg(1, 0x552a): "_InitApplicationStuff"},
		Header:      "# test\n",
	}
	text, n, err := Generate(o)
	if err != nil || n != 2 {
		t.Fatalf("Generate = %d, %v", n, err)
	}
	named := "[[function]]\nname = \"InitApplicationStuff\"\nsource = \"src/simantw/InitApplicationStuff.c\"\n" +
		"address = \"1:552a\"\ngap = 54\nsymbol = \"_InitApplicationStuff\"\n"
	unnamed := "[[function]]\nname = \"sa_1_5560\"\nsource = \"src/simantw/sa_1_5560.c\"\naddress = \"1:5560\"\n" +
		"gap = 160\nsymbol = \"_fn_1_5560\"\n"
	if !strings.Contains(text, named) || !strings.Contains(text, unnamed) {
		t.Errorf("text =\n%s", text)
	}
	// The larger gap goes first.
	if strings.Index(text, "sa_1_5560") > strings.Index(text, "InitApplicationStuff") {
		t.Error("the entries are not largest gap first")
	}
}

func TestGenerateFallsBackToTheAddressNameForASymbolThatIsNotAFileName(t *testing.T) {
	o := Options{
		Prefix: "sa",
		Starts: []Start{
			{Address: seg(1, 0x10), Program: true, Segmented: true},
			{Address: seg(1, 0x20), Program: true, Segmented: true},
			{Address: seg(1, 0x30), Program: true, Segmented: true},
		},
		SegmentEnds: map[uint32]uint32{1: 0x40},
		Names: map[uint32]string{
			seg(1, 0x10): "$I8_odd",
			seg(1, 0x20): "_Twice",
			seg(1, 0x30): "_Twice",
		},
	}
	text, _, err := Generate(o)
	if err != nil {
		t.Fatal(err)
	}
	// "$I8_odd" is not an identifier; "_Twice" names two starts, so neither takes it.
	for _, want := range []string{"name = \"sa_1_0010\"", "name = \"sa_1_0020\"", "name = \"sa_1_0030\""} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s in\n%s", want, text)
		}
	}
}

func TestReadTableAndStartsTakeSegmentOffsetAddresses(t *testing.T) {
	starts, err := ReadTable(strings.NewReader("address,end,size,kind,name\n1:0010,1:0020,16,program,a\n2:0000,2:0004,4,rtl,b\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(starts) != 2 || starts[0] != (Start{Address: seg(1, 0x10), Program: true, Segmented: true}) ||
		starts[1] != (Start{Address: seg(2, 0), Segmented: true}) {
		t.Fatalf("starts = %+v", starts)
	}
	plain, err := ReadStarts(strings.NewReader("# starts\n1:0010\n0x1:0x0020\n"))
	if err != nil || len(plain) != 2 || plain[1].Address != seg(1, 0x20) || !plain[1].Program || !plain[1].Segmented {
		t.Fatalf("ReadStarts = %+v, %v", plain, err)
	}
	if _, err := ReadStarts(strings.NewReader("1:0010\n0x00401000\n")); err == nil {
		t.Error("a list that mixes both forms was accepted")
	}
}

func TestReadAddressesAndHeadersTakeSegmentOffsetAddresses(t *testing.T) {
	got, err := ReadAddresses(strings.NewReader("address,size\n1:0010,4\n0x00401000,4\n"))
	if err != nil || !got[seg(1, 0x10)] || !got[0x401000] || len(got) != 2 {
		t.Fatalf("ReadAddresses = %v, %v", got, err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.c"), []byte("// 1:552a MATCH flags=/Ox size=6\nint a(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.cpp"), []byte("// 0x00401080 MATCH flags=/O2 size=8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := MatchedFromHeaders(dir)
	if err != nil || !m[seg(1, 0x552a)] || !m[0x401080] || len(m) != 2 {
		t.Fatalf("MatchedFromHeaders = %v, %v", m, err)
	}
}
