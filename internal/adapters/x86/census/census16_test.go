package census

import (
	"bytes"
	"strings"
	"testing"
)

func TestClassify16Shapes(t *testing.T) {
	cases := []struct {
		name string
		code []byte
		want Shape
	}{
		{"a getter: mov ax,[bx+8]; retf", []byte{0x8b, 0x47, 0x08, 0xcb}, ShapeLeaf},
		{"a near return with a pop: ret 4", []byte{0x33, 0xc0, 0xc2, 0x04, 0x00}, ShapeLeaf},
		{"a near call then return", []byte{0xe8, 0x00, 0x00, 0x33, 0xc0, 0xcb}, ShapeOneCall},
		{"a far call then return", []byte{0x9a, 0x00, 0x00, 0x00, 0x00, 0xcb}, ShapeOneCall},
		{"two far calls", []byte{0x9a, 0, 0, 0, 0, 0x9a, 0, 0, 0, 0, 0xcb}, ShapeCalls},
		{"a near jmp", []byte{0xe9, 0x10, 0x00}, ShapeThunk},
		{"a far jmp", []byte{0xea, 0x00, 0x00, 0x00, 0x00}, ShapeThunk},
		{"a call cut off by the end", []byte{0x33, 0xc0, 0xe8, 0x00}, ShapeUndecoded},
	}
	for _, c := range cases {
		if got := Classify16(c.code); got != c.want {
			t.Errorf("%s: Classify16 = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestClassify16ReadsOperandsAsSixteenBits(t *testing.T) {
	// 32-bit mode reads b8 as mov eax, imm32 and runs off the end; 16-bit mode reads mov ax, imm16 then retf.
	code := []byte{0xb8, 0x01, 0x00, 0xcb}
	if got := Classify16(code); got != ShapeLeaf {
		t.Errorf("Classify16 = %q, want leaf", got)
	}
	if got := Classify(code); got == ShapeLeaf {
		t.Errorf("Classify (32-bit) = %q: the two modes must differ on this code", got)
	}
}

func TestReadTableTakesSegmentOffsetAddresses(t *testing.T) {
	const table = "address,end,size,kind,name\n" +
		"1:552a,1:5530,6,program,a\n" +
		"0x2:0010,0x2:0014,4,program,b\n" +
		"1:5600,1:5604,4,rtl,c\n"
	rows, err := ReadTable(strings.NewReader(table))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Address != 1<<16|0x552a || !rows[0].Segmented ||
		rows[1].Address != 2<<16|0x10 || !rows[1].Segmented {
		t.Fatalf("rows = %+v", rows)
	}
	if _, err := ReadTable(strings.NewReader("address,size,kind\n0:0010,4,program\n")); err == nil {
		t.Error("segment 0 was accepted: a 16-bit program's segments are numbered from 1")
	}
}

func TestCountClassifiesSegmentedRowsAsSixteenBitAndWritesThemBack(t *testing.T) {
	image := map[uint32][]byte{
		1<<16 | 0x10: {0xb8, 0x01, 0x00, 0xcb},
		1<<16 | 0x20: {0x9a, 0, 0, 0, 0, 0xcb},
		2 << 16:      {0x33, 0xc0, 0xcb},
	}
	read := func(va uint32, n int) ([]byte, error) { return image[va][:n], nil }
	rows := []Row{
		{Address: 1<<16 | 0x10, Size: 4, Segmented: true},
		{Address: 1<<16 | 0x20, Size: 6, Segmented: true},
		{Address: 2 << 16, Size: 3, Segmented: true},
	}
	got, err := Count(rows, map[uint32]bool{2 << 16: true}, read)
	if err != nil {
		t.Fatal(err)
	}
	if got.Totals[ShapeLeaf].Functions != 1 || got.Totals[ShapeOneCall].Functions != 1 || got.Matched != 1 {
		t.Fatalf("totals = %+v, matched %d", got.Totals, got.Matched)
	}
	var out bytes.Buffer
	if err := got.WriteCSV(&out); err != nil {
		t.Fatal(err)
	}
	if want := "address,size,shape\n1:0010,4,leaf\n1:0020,6,one-call\n"; out.String() != want {
		t.Errorf("csv =\n%s\nwant\n%s", out.String(), want)
	}
}
