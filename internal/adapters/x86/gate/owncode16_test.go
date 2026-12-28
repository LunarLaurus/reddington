package gate

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// ownCodeTabled builds a function that jumps through a one-entry table inside itself:
//
//	jmp word ptr cs:[bx + table]   2e ff a7 05 00
//	table: dw target               07 00
//	target: retf                   cb
//
// The program's copy holds the offsets given.
func ownCodeTabled(t *testing.T, table, entry byte) Verdict {
	t.Helper()
	seg1 := make([]byte, 0x80)
	copy(seg1[0x10:], []byte{0x2e, 0xff, 0xa7, table, 0, entry, 0, 0xcb})
	cfg := workspace16(t, fx.NE([]fx.NESegment{{Code: true, Data: seg1}, {Data: make([]byte, 0x200)}}, nil, nil, nil))
	cfg.Function.Size = 8
	stub := &stubRunner{object: fx.OMF16(fx.Module16{Name: "F", Code: []byte{0x2e, 0xff, 0xa7, 5, 0, 7, 0, 0xcb},
		Refs: []fx.Ref16{
			{Offset: 3, Loc: fx.OMFOffset16, Segment: "F_TEXT"},
			{Offset: 5, Loc: fx.OMFOffset16, Segment: "F_TEXT"},
		}})}
	v, err := Check(context.Background(), cfg, stub)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSixteenBitAnOffsetIntoOtherCodeIsStillRefused(t *testing.T) {
	// The function starts at offset 4 of segment 0 of the module and is 8 bytes long.
	c := &compare16{off: 0x10, code: object.Function{Segment: 0, Offset: 4, Bytes: make([]byte, 8)}}
	cases := map[string]struct{ ls, addend int }{
		"before the function":         {0, 3},
		"the first byte after it":     {0, 12},
		"another segment of the unit": {1, 6},
	}
	for name, k := range cases {
		if why := c.ownCode(k.ls, k.addend, 0x12); !strings.Contains(why, "outside the function") {
			t.Errorf("%s: %q", name, why)
		}
	}
	if why := c.ownCode(0, 6, 0x12); why != "" {
		t.Errorf("an offset inside the function, 2 bytes in: %q", why)
	}
	if why := c.ownCode(0, 11, 0x17); why != "" {
		t.Errorf("the last byte of the function: %q", why)
	}
	if why := c.ownCode(0, 4, 0x10); why != "" {
		t.Errorf("the first byte of the function: %q", why)
	}
	if why := c.ownCode(0, 6, 0x13); !strings.Contains(why, "own code") {
		t.Errorf("a distance one off: %q", why)
	}
}

func TestSixteenBitAJumpTableInTheFunctionIsResolved(t *testing.T) {
	v := ownCodeTabled(t, 0x15, 0x17)
	if !v.Same || v.Resolved != 2 || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
}

func TestSixteenBitAWrongJumpTableOffsetIsDifferent(t *testing.T) {
	for name, at := range map[string][2]byte{"the table": {0x16, 0x17}, "an entry": {0x15, 0x16}} {
		t.Run(name, func(t *testing.T) {
			v := ownCodeTabled(t, at[0], at[1])
			if v.Same || !strings.Contains(v.Reason, "own code") {
				t.Fatalf("verdict %+v", v)
			}
		})
	}
}
