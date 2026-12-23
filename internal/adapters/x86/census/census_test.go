package census

import (
	"strings"
	"testing"
)

func TestClassifyShapes(t *testing.T) {
	cases := []struct {
		name string
		code []byte
		want Shape
	}{
		{"a jmp to another function", []byte{0xe9, 0x10, 0x00, 0x00, 0x00}, ShapeThunk},
		{"a jmp through the import table", []byte{0xff, 0x25, 0x00, 0x10, 0x40, 0x00}, ShapeThunk},
		{"an unwind fragment: lea ecx,[ebp-0x10]; jmp", []byte{0x8d, 0x4d, 0xf0, 0xe9, 0x00, 0x00, 0x00, 0x00}, ShapeFragment},
		{"a getter: mov eax,[ecx+8]; ret", []byte{0x8b, 0x41, 0x08, 0xc3}, ShapeLeaf},
		{"a setter with ret 4", []byte{0x8b, 0x44, 0x24, 0x04, 0x89, 0x41, 0x08, 0xc2, 0x04, 0x00}, ShapeLeaf},
		{"a call then return 0", []byte{0xe8, 0x00, 0x00, 0x00, 0x00, 0x33, 0xc0, 0xc3}, ShapeOneCall},
		{"two calls", []byte{0xe8, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3}, ShapeCalls},
		{"an indirect call counts as a call", []byte{0xff, 0x15, 0x00, 0x10, 0x40, 0x00, 0xc3}, ShapeOneCall},
		{"code that runs off its end", []byte{0x33, 0xc0, 0x40}, ShapeNoReturn},
		{"an instruction cut off by the end", []byte{0x33, 0xc0, 0xe8, 0x00}, ShapeUndecoded},
		{"nothing at all", nil, ShapeUndecoded},
	}
	for _, c := range cases {
		if got := Classify(c.code); got != c.want {
			t.Errorf("%s: Classify = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestClassifyCountsAConditionalJumpAsPartOfTheFunction(t *testing.T) {
	// test eax,eax; jz +1; inc eax; ret: a branch inside the function is not a thunk or a fragment.
	code := []byte{0x85, 0xc0, 0x74, 0x01, 0x40, 0xc3}
	if got := Classify(code); got != ShapeLeaf {
		t.Errorf("Classify = %q, want %q", got, ShapeLeaf)
	}
}

func TestReadTableKeepsOnlyProgramRows(t *testing.T) {
	csv := "# a comment line\n" +
		"address,end,size,kind,name,name_from,detail,called_by,calls,imports,in_ghidra_list,found_by\n" +
		"0x00401000,0x00401004,4,program,fn_00401000,address,,0,,,yes,ghidra\n" +
		"0x00401010,0x00401016,6,thunk,fn_00401010,address,,0,,,no,call\n" +
		"0x00401020,0x00401030,16,rtl,_strlen,rtl,,0,,,yes,ghidra\n"
	rows, err := ReadTable(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Address != 0x00401000 || rows[0].Size != 4 {
		t.Fatalf("rows = %+v, want the one program row", rows)
	}
}

func TestReadTableTakesTheOlderGameKind(t *testing.T) {
	// Tables written before `map` (Widget Workshop's own tool) call the program's code "game".
	csv := "address,end,size,kind,class\n0x00410000,0x0041006e,110,rtl,\n0x00420000,0x00420004,4,game,\n0x00420010,0x00420015,5,mfc,\n"
	rows, err := ReadTable(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Address != 0x00420000 {
		t.Fatalf("rows = %+v, want the one game row", rows)
	}
}

func TestReadTableRefusesATableWithoutTheColumns(t *testing.T) {
	if _, err := ReadTable(strings.NewReader("address,end\n0x1,0x2\n")); err == nil {
		t.Fatal("a table without size and kind was accepted")
	}
}

func TestCountSortsAndTotals(t *testing.T) {
	image := map[uint32][]byte{
		0x1000: {0x8b, 0x41, 0x08, 0xc3},
		0x1010: {0xe9, 0x00, 0x00, 0x00, 0x00},
		0x1020: {0x8b, 0x41, 0x0c, 0xc3},
	}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	rows := []Row{{Address: 0x1000, Size: 4}, {Address: 0x1010, Size: 5}, {Address: 0x1020, Size: 4}}
	got, err := Count(rows, map[uint32]bool{0x1020: true}, read)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 2 {
		t.Fatalf("entries = %+v, want the two unmatched functions", got.Entries)
	}
	if got.Totals[ShapeLeaf].Functions != 1 || got.Totals[ShapeLeaf].Bytes != 4 || got.Totals[ShapeThunk].Functions != 1 {
		t.Fatalf("totals = %+v", got.Totals)
	}
	if got.Matched != 1 {
		t.Fatalf("matched = %d, want 1", got.Matched)
	}
	want := "2 unmatched functions, 9 bytes (1 matched left out): leaf 1 (4 bytes), one-call 0 (0 bytes), calls 0 (0 bytes), " +
		"thunk 1 (5 bytes), fragment 0 (0 bytes), no-return 0 (0 bytes), undecoded 0 (0 bytes)"
	if s := got.Summary(); s != want {
		t.Errorf("Summary =\n%s\nwant\n%s", s, want)
	}
}
