package pe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// early builds a small image of the pre-release layout: one code and one data section.
func early() []byte {
	le := binary.LittleEndian
	b := make([]byte, 0x220)
	copy(b, "MZ")
	le.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	le.PutUint16(b[0x46:], 2)
	for i, v := range []uint32{0x10004, 0x400000, 0x30000} {
		le.PutUint32(b[0x40+earlyEntry+4*i:], v)
	}
	for i, v := range []uint32{0x10000, 8, 0x200, 16, 0x2005, 0, 0x20000, 32, 0x210, 16, 0x2003, 0} {
		le.PutUint32(b[0x40+earlySections+4*i:], v)
	}
	copy(b[0x200:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	return b
}

func TestParseEarlyLayout(t *testing.T) {
	img, err := Parse(early())
	if err != nil {
		t.Fatal(err)
	}
	if img.Base != 0x400000 || img.Entry != 0x410004 || len(img.Sections) != 2 {
		t.Fatalf("image = %+v", img)
	}
	got, err := img.ReadAt(0x410002, 3)
	if err != nil || !bytes.Equal(got, []byte{3, 4, 5}) {
		t.Fatalf("ReadAt = %v, %v", got, err)
	}
	if _, err := img.ReadAt(0x410006, 4); err == nil {
		t.Error("read past the virtual size succeeded")
	}
	if !img.InitialisedData(0x420000, 4) || img.InitialisedData(0x410000, 4) {
		t.Error("code and data are not told apart")
	}
}

func TestEarlyLayoutRejectsDamage(t *testing.T) {
	for name, edit := range map[string]func([]byte){
		"no sections":   func(b []byte) { b[0x46] = 0 },
		"too many":      func(b []byte) { b[0x46] = 90 },
		"no valid flag": func(b []byte) { binary.LittleEndian.PutUint32(b[0x40+earlySections+16:], 5) },
		"past the file": func(b []byte) { binary.LittleEndian.PutUint32(b[0x40+earlySections+12:], 0x1000) },
	} {
		b := early()
		edit(b)
		if _, err := Parse(b); !errors.Is(err, ErrNotPE32) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
