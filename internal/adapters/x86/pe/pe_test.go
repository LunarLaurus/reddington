package pe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestReadAt(t *testing.T) {
	data := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	img, err := Parse(x86fixture.PE(0x400000, data))
	if err != nil {
		t.Fatal(err)
	}
	if img.Base != 0x400000 || len(img.Sections) != 1 || img.Sections[0].Name != ".text" || img.Sections[0].VA != 0x401000 {
		t.Fatalf("image = %+v", img)
	}
	got, err := img.ReadAt(0x401002, 3)
	if err != nil || !bytes.Equal(got, []byte{3, 4, 5}) {
		t.Fatalf("ReadAt = %v, %v", got, err)
	}
	for _, c := range []struct {
		va uint32
		n  int
	}{{0x401006, 3}, {0x400fff, 1}, {0x402000, 1}, {0x401000, -1}} {
		if _, err := img.ReadAt(c.va, c.n); err == nil {
			t.Errorf("ReadAt(%#x, %d) succeeded", c.va, c.n)
		}
	}
}

func TestRejectsWhatIsNotPE32I386(t *testing.T) {
	good := x86fixture.PE(0x400000, []byte{1})
	mutate := func(off int, v uint16) []byte {
		b := append([]byte(nil), good...)
		binary.LittleEndian.PutUint16(b[off:], v)
		return b
	}
	cases := map[string][]byte{
		"empty":       nil,
		"not MZ":      []byte("ZM" + string(make([]byte, 100))),
		"no PE sig":   append([]byte("MZ"), make([]byte, 200)...),
		"x64 machine": mutate(0x80+4, 0x8664),
		"PE32+ magic": mutate(0x80+24, 0x20b),
	}
	for name, raw := range cases {
		if _, err := Parse(raw); !errors.Is(err, ErrNotPE32) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestEveryTruncationIsSafe(t *testing.T) {
	raw := x86fixture.PE(0x400000, []byte{1, 2, 3})
	for n := 0; n < 0x80+24+96+40; n++ {
		if _, err := Parse(raw[:n]); err == nil {
			t.Fatalf("a %d-byte prefix parsed without error", n)
		}
	}
	// A header that parses but whose section data is cut off must fail in ReadAt, not panic.
	img, err := Parse(raw[:0x201])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := img.ReadAt(0x401000, 3); err == nil {
		t.Fatal("ReadAt on a cut-off section succeeded")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(x86fixture.PE(0x400000, []byte{1, 2, 3}))
	f.Fuzz(func(t *testing.T, data []byte) {
		img, err := Parse(data)
		if err != nil {
			return
		}
		for _, s := range img.Sections {
			_, _ = img.ReadAt(s.VA, 4)
		}
	})
}

func TestFileOffset(t *testing.T) {
	img, err := Parse(x86fixture.PE(0x400000, []byte{1, 2, 3, 4, 5, 6, 7, 8}))
	if err != nil {
		t.Fatal(err)
	}
	off, err := img.FileOffset(0x401002, 3)
	if err != nil || off != 0x202 {
		t.Fatalf("FileOffset = %#x, %v; want 0x202", off, err)
	}
	if off, err := img.FileOffset(0x401000, 8); err != nil || off != 0x200 {
		t.Fatalf("whole section: %#x, %v", off, err)
	}
	for _, c := range []struct {
		va uint32
		n  int
	}{{0x401006, 3}, {0x400fff, 1}, {0x402000, 1}, {0x401000, 0}, {0x401000, -1}} {
		if _, err := img.FileOffset(c.va, c.n); err == nil {
			t.Errorf("FileOffset(%#x, %d) succeeded", c.va, c.n)
		}
	}
}

func TestContainsIsTheVirtualExtentOfASection(t *testing.T) {
	img, err := Parse(x86fixture.PE(0x400000, []byte{1, 2, 3, 4, 5, 6, 7, 8}))
	if err != nil {
		t.Fatal(err)
	}
	for va, want := range map[uint32]bool{0x401000: true, 0x401007: true, 0x401008: false, 0x400fff: false, 0: false, 0x402000: false} {
		if got := img.Contains(va); got != want {
			t.Errorf("Contains(%#x) = %v, want %v", va, got, want)
		}
	}
}

func TestDataExtentCountsTheFileBackedBytesOfADataSection(t *testing.T) {
	text := []byte{1, 2, 3, 4}
	data := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	// .data is at 0x402000: 8 bytes in the file, 8 more the loader fills with zeros.
	img, err := Parse(x86fixture.PEWithDataTail(0x400000, text, data, 8))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name       string
		va         uint32
		n          int
		fileBacked int
		ok         bool
	}{
		{"all in the file", 0x402000, 8, 8, true},
		{"all in the zero-filled tail", 0x402008, 8, 0, true},
		{"across the end of the file bytes", 0x402006, 4, 2, true},
		{"past the end of the section in memory", 0x40200c, 8, 0, false},
		{"in code", 0x401000, 4, 0, false},
		{"outside every section", 0x403000, 1, 0, false},
		{"nothing", 0x402000, 0, 0, false},
	} {
		fb, ok := img.DataExtent(c.va, c.n)
		if ok != c.ok || (ok && fb != c.fileBacked) {
			t.Errorf("%s: DataExtent(%#x, %d) = %d, %v; want %d, %v", c.name, c.va, c.n, fb, ok, c.fileBacked, c.ok)
		}
	}
	if img.InitialisedData(0x402008, 4) {
		t.Error("InitialisedData accepted the zero-filled tail; it must stay file-backed only")
	}
}

func TestInitialisedDataIsADataSectionThatIsNotCode(t *testing.T) {
	text := []byte{1, 2, 3, 4}
	data := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	img, err := Parse(x86fixture.PEWithData(0x400000, text, data))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		va   uint32
		n    int
		want bool
	}{
		{"the whole data section", 0x402000, 8, true},
		{"inside the data section", 0x402003, 2, true},
		{"past the end of the data section", 0x402004, 5, false},
		{"code", 0x401000, 4, false},
		{"outside every section", 0x403000, 1, false},
		{"nothing", 0x402000, 0, false},
	} {
		if got := img.InitialisedData(c.va, c.n); got != c.want {
			t.Errorf("%s: InitialisedData(%#x, %d) = %v, want %v", c.name, c.va, c.n, got, c.want)
		}
	}
}
