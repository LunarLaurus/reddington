package omf

import (
	"bytes"
	"errors"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// bakpatted is build16 with one more record before its MODEND.
func bakpatted(body []byte) []byte {
	raw := build16()
	end := len(raw) - len(x86fixture.OMFRecord(0x8A, []byte{0}))
	out := append(append([]byte(nil), raw[:end]...), x86fixture.OMFRecord(0xB2, body)...)
	return append(out, raw[end:]...)
}

func TestABackpatchAddsItsValueAtItsPlace(t *testing.T) {
	// Segment 1, words: add 0x1234 at offset 6 and 0xffff (that is, -1) at offset 9, where 0 stands.
	obj, err := Parse(bakpatted([]byte{1, 1, 6, 0, 0x34, 0x12, 9, 0, 0xff, 0xff}))
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("_f")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Bytes[6:8]; got[0] != 0x34 || got[1] != 0x12 {
		t.Errorf("bytes at 6: % x", got)
	}
	if got := f.Bytes[9:11]; got[0] != 0xff || got[1] != 0xff {
		t.Errorf("bytes at 9: % x", got)
	}
}

func bakpatFind16(t *testing.T, body []byte) []byte {
	t.Helper()
	obj, err := Parse(bakpatted(body))
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("_f")
	if err != nil {
		t.Fatal(err)
	}
	return f.Bytes
}

func TestABackpatchOfAByteAddsAndWraps(t *testing.T) {
	// Location type 0, a byte: 0x9a + 0xff wraps to 0x99; the next byte is untouched.
	got := bakpatFind16(t, []byte{1, 0, 0, 0, 0xff, 0})
	if got[0] != 0x99 || got[1] != 0 {
		t.Errorf("bytes: % x", got[:2])
	}
}

func TestABackpatchOfAWordCarriesOutOfTheWordAndNoFurther(t *testing.T) {
	// Location type 1 at offset 5, where a1 00 stands: 0x00a1 + 0xff5f is 0x10000, which wraps to 0 in the word.
	got := bakpatFind16(t, []byte{1, 1, 5, 0, 0x5f, 0xff})
	if got[5] != 0 || got[6] != 0 || got[7] != 0 {
		t.Errorf("bytes: % x", got[4:9])
	}
}

func TestABackpatchOfADoublewordAddsAcrossAllFourBytes(t *testing.T) {
	// Location type 2 at offset 0 of the 16-bit record form: 2-byte offset and value, added to a 4-byte location.
	// 9a 00 00 00 is 0x0000009a; adding 0x0101 gives 0x0000019b.
	got := bakpatFind16(t, []byte{1, 2, 0, 0, 0x01, 0x01})
	if got[0] != 0x9b || got[1] != 0x01 || got[2] != 0 || got[3] != 0 {
		t.Errorf("bytes: % x", got[:4])
	}
}

func TestSeveralBackpatchesAllApply(t *testing.T) {
	got := bakpatFind16(t, []byte{1, 0, 5, 0, 1, 0, 8, 0, 2, 0})
	if got[5] != 0xa2 || got[8] != 0xba {
		t.Errorf("bytes: % x", got)
	}
}

// bakpatted32 is build32 with one 32-bit BAKPAT record (0xB3) before its MODEND.
func bakpatted32(body []byte) []byte {
	raw := build32()
	end := len(raw) - len(x86fixture.OMFRecord(0x8B, []byte{0}))
	out := append(append([]byte(nil), raw[:end]...), x86fixture.OMFRecord(0xB3, body)...)
	return append(out, raw[end:]...)
}

func TestTheThirtyTwoBitBackpatchHasFourByteFields(t *testing.T) {
	// Segment 1, a doubleword at offset 4 (05 06 07 08) plus 0x00000100.
	obj, err := Parse(bakpatted32([]byte{1, 2, 4, 0, 0, 0, 0, 1, 0, 0}))
	if err != nil {
		t.Fatal(err)
	}
	f, err := obj.Find("foo")
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{1, 2, 3, 4, 5, 7, 7, 8}; !bytes.Equal(f.Bytes, want) {
		t.Fatalf("bytes % x, want % x", f.Bytes, want)
	}
}

func TestObjectsWithoutABackpatchParseAsTheyDid(t *testing.T) {
	// The 16-bit and 32-bit test modules hold no BAKPAT; their bytes and masks are those the other tests pin.
	obj16, err := Parse(build16())
	if err != nil {
		t.Fatal(err)
	}
	f16, err := obj16.Find("_f")
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x9a, 0, 0, 0, 0, 0xa1, 0, 0, 0xb8, 0, 0, 0xcb}; !bytes.Equal(f16.Bytes, want) {
		t.Errorf("16-bit bytes % x", f16.Bytes)
	}
	obj32, err := Parse(build32())
	if err != nil {
		t.Fatal(err)
	}
	f32, err := obj32.Find("foo")
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{1, 2, 3, 4, 5, 6, 7, 8}; !bytes.Equal(f32.Bytes, want) {
		t.Errorf("32-bit bytes % x", f32.Bytes)
	}
}

func TestABackpatchThatCannotBeAppliedIsAnError(t *testing.T) {
	for name, c := range map[string]struct {
		body []byte
		want error
	}{
		"past the data":     {[]byte{1, 1, 0x40, 0, 1, 0}, ErrCorrupt},
		"straddles the end": {[]byte{1, 1, 11, 0, 1, 0}, ErrCorrupt},
		"unknown segment":   {[]byte{9, 1, 6, 0, 1, 0}, ErrCorrupt},
		"unknown location":  {[]byte{1, 3, 6, 0, 1, 0}, ErrUnsupported},
		"cut off":           {[]byte{1, 1, 6, 0, 1}, ErrCorrupt},
	} {
		if _, err := Parse(bakpatted(c.body)); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
