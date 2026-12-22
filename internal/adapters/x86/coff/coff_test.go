package coff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

var funcs = []x86fixture.Func{
	{Name: "?a@@YAHXZ", Code: []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}, Fixups: []int{4}},
	{Name: "_b", Code: []byte{0x33, 0xc0, 0xc3}},
}

func TestParseFunctionsAndRelocationMask(t *testing.T) {
	obj, err := Parse(x86fixture.COFF(funcs))
	if err != nil {
		t.Fatal(err)
	}
	if obj.Format != "coff" || len(obj.Segments) != 1 || obj.Segments[0].Name != ".text" || !obj.Segments[0].Code {
		t.Fatalf("segments = %+v", obj.Segments)
	}
	if len(obj.Externs) != 1 || obj.Externs[0] != "_ext" {
		t.Fatalf("externs = %v", obj.Externs)
	}
	a, err := obj.Find("?a@@YAHXZ") // a name longer than 8 bytes lives in the string table
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes, funcs[0].Code) {
		t.Fatalf("a = %x", a.Bytes)
	}
	for i, m := range a.Mask {
		if want := i >= 4 && i < 8; m != want {
			t.Fatalf("mask[%d] = %v", i, m)
		}
	}
	b, err := obj.Find("_b")
	if err != nil || !bytes.Equal(b.Bytes, funcs[1].Code) {
		t.Fatalf("b = %+v, %v", b, err)
	}
	if _, err := obj.Find("missing"); !errors.Is(err, object.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestEveryTruncationIsAnError(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	for n := 0; n < len(raw); n++ {
		if _, err := Parse(raw[:n]); err == nil {
			t.Fatalf("a %d-byte prefix of a %d-byte object parsed without error", n, len(raw))
		}
	}
}

func TestEveryByteFlipIsSafe(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	for i := range raw {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			bad := append([]byte(nil), raw...)
			bad[i] ^= x
			_, _ = Parse(bad)
		}
	}
}

func TestRefusals(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	arm := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(arm, 0x1c0)
	if _, err := Parse(arm); !errors.Is(err, ErrUnsupported) {
		t.Errorf("non-i386 machine: got %v", err)
	}
	big := make([]byte, 64)
	big[2], big[3] = 0xff, 0xff
	if _, err := Parse(big); !errors.Is(err, ErrUnsupported) {
		t.Errorf("bigobj: got %v", err)
	}
	if _, err := Parse([]byte("MZ" + string(make([]byte, 40)))); !errors.Is(err, ErrCorrupt) {
		t.Errorf("exe: got %v", err)
	}
	if _, err := Parse(nil); !errors.Is(err, ErrCorrupt) {
		t.Errorf("empty: got %v", err)
	}
}

func TestRelocationOutsideDataIsAnError(t *testing.T) {
	raw := x86fixture.COFF(funcs)
	// The relocation table follows the 20-byte header, 40-byte section header and 13 bytes of code.
	rel := 20 + 40 + 13
	binary.LittleEndian.PutUint32(raw[rel:], 0x1000)
	if _, err := Parse(raw); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(x86fixture.COFF(funcs))
	f.Add([]byte{})
	f.Add(make([]byte, 20))
	f.Fuzz(func(t *testing.T, data []byte) {
		obj, err := Parse(data)
		if err != nil {
			return
		}
		for _, s := range obj.Segments {
			if len(s.Mask) != len(s.Data) {
				t.Fatalf("segment %q: mask %d, data %d", s.Name, len(s.Mask), len(s.Data))
			}
		}
		for _, p := range obj.Publics {
			if p.Segment < 0 || p.Segment >= len(obj.Segments) {
				t.Fatalf("public %q points at segment %d", p.Name, p.Segment)
			}
		}
		_, _ = obj.Functions()
	})
}
