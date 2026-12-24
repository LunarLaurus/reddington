package landing

import (
	"bytes"
	"errors"
	"testing"
)

var borlandFill = []byte{0x00, 0xCC, 0x90}

func readerOf(code []byte, start uint32) TailReader {
	return func(va uint32, n int) ([]byte, error) {
		off := int(va - start)
		if off < 0 || off+n > len(code) {
			return nil, errors.New("outside the code")
		}
		return code[off : off+n], nil
	}
}

func TestATailOfFillBytesIsPadding(t *testing.T) {
	code := append([]byte{0x55, 0xC3}, bytes.Repeat([]byte{0xCC}, 6)...)
	got := ClassifyTail(0x401000, 2, 8, readerOf(code, 0x401000), borlandFill)
	if got.Class != TailPadding || got.Start != 0x401002 || got.Length != 6 {
		t.Fatalf("tail = %+v", got)
	}
	if got.String() != "padding, 6 bytes" {
		t.Fatalf("text = %q", got.String())
	}
}

func TestATailThatHoldsOtherBytesIsOpen(t *testing.T) {
	code := append([]byte{0x55, 0xC3}, 0xCC, 0xCC, 0x8B, 0x01)
	got := ClassifyTail(0x401000, 2, 6, readerOf(code, 0x401000), borlandFill)
	if got.Class != TailOpen || got.Start != 0x401002 || got.Length != 4 || got.String() != "open, 4 bytes" {
		t.Fatalf("tail = %+v", got)
	}
}

func TestATailIsNeverPaddingWithoutTheTargetsBytes(t *testing.T) {
	got := ClassifyTail(0x401000, 2, 8, nil, borlandFill)
	if got.Class != TailOpen {
		t.Fatalf("an unproven tail was called %q", got.Class)
	}
	failing := func(uint32, int) ([]byte, error) { return nil, errors.New("unreadable") }
	if got := ClassifyTail(0x401000, 2, 8, failing, borlandFill); got.Class != TailOpen {
		t.Fatalf("an unreadable tail was called %q", got.Class)
	}
	if got := ClassifyTail(0x401000, 2, 8, readerOf(make([]byte, 8), 0x401000), nil); got.Class != TailOpen {
		t.Fatalf("with no fill rule a tail was called %q", got.Class)
	}
}

func TestNoTailMeansNone(t *testing.T) {
	for _, gap := range []int{0, 4, 3} {
		got := ClassifyTail(0x401000, 4, gap, nil, borlandFill)
		if got.Class != TailNone || got.Length != 0 || got.String() != "none" {
			t.Fatalf("gap %d: tail = %+v", gap, got)
		}
	}
}
