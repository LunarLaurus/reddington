package pe

import (
	"encoding/binary"
	"testing"
)

// richImage builds a DOS header with a Rich header of the given comp.id/count pairs, masked with key, and e_lfanew set.
func richImage(key uint32, entries [][2]uint32) []byte {
	buf := make([]byte, 0x80)
	copy(buf, "MZ")
	words := []uint32{0x536E6144 ^ key, key, key, key} // "DanS" and three zero words, all masked
	for _, e := range entries {
		words = append(words, e[0]^key, e[1]^key)
	}
	for _, w := range words {
		buf = binary.LittleEndian.AppendUint32(buf, w)
	}
	buf = append(buf, 'R', 'i', 'c', 'h')
	buf = binary.LittleEndian.AppendUint32(buf, key)
	for len(buf)%16 != 0 {
		buf = append(buf, 0)
	}
	binary.LittleEndian.PutUint32(buf[0x3C:], uint32(len(buf)))
	return append(buf, 'P', 'E', 0, 0)
}

func TestRichHeaderEntriesAreUnmasked(t *testing.T) {
	raw := richImage(0x1234abcd, [][2]uint32{{0x00600c05, 362}, {0x00010000, 499}})
	got, ok, err := RichHeader(raw)
	if err != nil || !ok {
		t.Fatalf("RichHeader: ok=%v err=%v", ok, err)
	}
	want := []RichEntry{{CompID: 0x00600c05, Count: 362}, {CompID: 0x00010000, Count: 499}}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	if got[0].Product() != 0x60 || got[0].Build() != 3077 {
		t.Errorf("product/build: got %#x/%d", got[0].Product(), got[0].Build())
	}
}

func TestAnImageWithoutARichHeaderSaysSo(t *testing.T) {
	raw := make([]byte, 0x84)
	copy(raw, "MZ")
	binary.LittleEndian.PutUint32(raw[0x3C:], 0x80)
	copy(raw[0x80:], "PE\x00\x00")
	if _, ok, err := RichHeader(raw); ok || err != nil {
		t.Fatalf("got ok=%v err=%v, want no header and no error", ok, err)
	}
}

func TestABrokenRichHeaderIsAnError(t *testing.T) {
	raw := richImage(0x1234abcd, [][2]uint32{{0x00600c05, 1}})
	raw[0x80] ^= 0xff // break "DanS", which richImage writes right after its 0x80-byte DOS area
	if _, _, err := RichHeader(raw); err == nil {
		t.Fatal("a Rich marker without its DanS start was accepted")
	}
}

func TestATruncatedImageIsAnError(t *testing.T) {
	if _, _, err := RichHeader([]byte("MZ")); err == nil {
		t.Fatal("a two-byte image was accepted")
	}
}
