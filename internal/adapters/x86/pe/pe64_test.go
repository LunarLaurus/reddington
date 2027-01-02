package pe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func syntheticPE64(base uint64, text []byte, withRich bool) []byte {
	le := binary.LittleEndian
	const peOff = 0x80
	const optSize = 240 // standard PE32+ optional header with 16 data directories
	const secOff = peOff + 24 + optSize
	const rawOff = 0x200

	buf := make([]byte, rawOff+len(text))
	copy(buf, "MZ")
	if withRich {
		const key = uint32(0x42421337)
		// Write a minimal Rich header in the DOS stub area [0x40..0x60).
		words := []uint32{0x536E6144 ^ key, key, key, key, 0x010575cf ^ key, 7 ^ key}
		for i, w := range words {
			le.PutUint32(buf[0x40+i*4:], w)
		}
		copy(buf[0x40+len(words)*4:], "Rich")
		le.PutUint32(buf[0x40+len(words)*4+4:], key)
	}
	le.PutUint32(buf[0x3c:], peOff)
	copy(buf[peOff:], "PE\x00\x00")
	le.PutUint16(buf[peOff+4:], machineAMD64)
	le.PutUint16(buf[peOff+6:], 1)
	le.PutUint16(buf[peOff+20:], optSize)

	opt := peOff + 24
	le.PutUint16(buf[opt:], magicPE32Plus)
	le.PutUint32(buf[opt+16:], 0x1000) // entry RVA
	le.PutUint64(buf[opt+24:], base)   // 64-bit ImageBase
	le.PutUint32(buf[opt+32:], 0x1000) // SectionAlignment
	le.PutUint32(buf[opt+108:], 16)    // NumberOfRvaAndSizes
	// Export=0, Import=1, Exception=3, Reloc=5, TLS=9
	putDir := func(idx int, rva, sz uint32) {
		le.PutUint32(buf[opt+112+idx*8:], rva)
		le.PutUint32(buf[opt+112+idx*8+4:], sz)
	}
	putDir(0, 0x2000, 0x40)
	putDir(1, 0x3000, 0x80)
	putDir(3, 0x4000, 0xc0)
	putDir(5, 0x5000, 0x10)
	putDir(9, 0x6000, 0x28)

	copy(buf[secOff:], ".text")
	le.PutUint32(buf[secOff+8:], uint32(len(text)))
	le.PutUint32(buf[secOff+12:], 0x1000)
	le.PutUint32(buf[secOff+16:], uint32(len(text)))
	le.PutUint32(buf[secOff+20:], rawOff)
	le.PutUint32(buf[secOff+36:], 0x60000020)

	copy(buf[rawOff:], text)
	return buf
}

func TestParsePE32PlusAndReadAt(t *testing.T) {
	const base = uint64(0x140000000)
	data := []byte{0x48, 0x83, 0xec, 0x28, 0x33, 0xc0, 0x90, 0xc3}
	raw := syntheticPE64(base, data, true)
	img, err := ParsePE32Plus(raw)
	if err != nil {
		t.Fatal(err)
	}
	if img.Base != base || img.Entry != base+0x1000 || img.SectionAlignment != 0x1000 {
		t.Fatalf("header mismatch: base=%#x entry=%#x align=%#x", img.Base, img.Entry, img.SectionAlignment)
	}
	if img.ExportRVA != 0x2000 || img.ExportSize != 0x40 ||
		img.ImportRVA != 0x3000 || img.ImportSize != 0x80 ||
		img.ExceptionRVA != 0x4000 || img.ExceptionSize != 0xc0 ||
		img.RelocRVA != 0x5000 || img.RelocSize != 0x10 ||
		img.TLSRVA != 0x6000 || img.TLSSize != 0x28 {
		t.Fatalf("directories = %+v", img)
	}
	if len(img.Sections) != 1 || img.Sections[0].Name != ".text" || img.Sections[0].VA != base+0x1000 {
		t.Fatalf("sections = %+v", img.Sections)
	}
	got, err := img.ReadAt(base+0x1002, 3)
	if err != nil || !bytes.Equal(got, []byte{0xec, 0x28, 0x33}) {
		t.Fatalf("ReadAt = %x, %v", got, err)
	}
	off, err := img.FileOffset(base+0x1002, 3)
	if err != nil || off != 0x202 {
		t.Fatalf("FileOffset = %#x, %v", off, err)
	}
	for _, c := range []struct {
		va uint64
		n  int
	}{
		{base + 0x1006, 3},
		{base + 0x0fff, 1},
		{base + 0x2000, 1},
		{base + 0x1000, -1},
	} {
		if _, err := img.ReadAt(c.va, c.n); err == nil {
			t.Errorf("ReadAt(%#x, %d) succeeded", c.va, c.n)
		}
	}
	if !img.Contains(base+0x1000) || !img.Contains(base+0x1007) || img.Contains(base+0x1008) || img.Contains(0) {
		t.Errorf("Contains returned unexpected result")
	}

	// RichHeader must work on PE32+ images without modification.
	entries, ok, err := RichHeader(raw)
	if err != nil || !ok || len(entries) != 1 || entries[0] != (RichEntry{CompID: 0x010575cf, Count: 7}) {
		t.Fatalf("RichHeader = %v, ok=%v, err=%v", entries, ok, err)
	}
}

func TestParsePE32PlusRefusals(t *testing.T) {
	good := syntheticPE64(0x140000000, []byte{0xc3}, false)
	mutate16 := func(off int, v uint16) []byte {
		b := bytes.Clone(good)
		binary.LittleEndian.PutUint16(b[off:], v)
		return b
	}
	cases := map[string][]byte{
		"empty":      nil,
		"not MZ":     []byte("ZM" + string(make([]byte, 100))),
		"no PE sig":  append([]byte("MZ"), make([]byte, 200)...),
		"i386 PE32":  x86fixture.PE(0x400000, []byte{0xc3}),
		"i386 mach":  mutate16(0x80+4, machineI386),
		"PE32 magic": mutate16(0x80+24, magicPE32),
	}
	for name, raw := range cases {
		if _, err := ParsePE32Plus(raw); !errors.Is(err, ErrNotPE32Plus) {
			t.Errorf("%s: got %v, want ErrNotPE32Plus", name, err)
		}
	}
	// PE32 Parse must also reject PE32+.
	if _, err := Parse(good); !errors.Is(err, ErrNotPE32) {
		t.Errorf("Parse(PE32+): got %v, want ErrNotPE32", err)
	}
}

func TestParsePE32PlusEveryTruncationIsSafe(t *testing.T) {
	raw := syntheticPE64(0x140000000, []byte{1, 2, 3}, false)
	for n := 0; n < 0x80+24+240+40; n++ {
		if _, err := ParsePE32Plus(raw[:n]); err == nil {
			t.Fatalf("a %d-byte prefix parsed without error", n)
		}
	}
	img, err := ParsePE32Plus(raw[:0x201])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := img.ReadAt(0x140001000, 3); err == nil {
		t.Fatal("ReadAt on a cut-off section succeeded")
	}
}
