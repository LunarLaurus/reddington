package coff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
)

// amd64RelocFixture describes one COFF relocation entry for buildAMD64Obj.
type amd64RelocFixture struct {
	offset uint32
	sym    uint32
	typ    uint16
}

// amd64SecFixture describes one section for buildAMD64Obj.
type amd64SecFixture struct {
	name   string
	flags  uint32
	data   []byte
	relocs []amd64RelocFixture
}

// amd64SymFixture describes one COFF symbol (no aux records) for buildAMD64Obj.
type amd64SymFixture struct {
	name    string
	value   uint32
	section int16
	typ     uint16
	class   byte
}

func buildAMD64Obj(machine uint16, secs []amd64SecFixture, syms []amd64SymFixture) []byte {
	le := binary.LittleEndian
	var strtab bytes.Buffer
	strtab.Write([]byte{0, 0, 0, 0}) // length placeholder
	intern := func(s string) uint32 {
		off := uint32(strtab.Len())
		strtab.WriteString(s)
		strtab.WriteByte(0)
		return off
	}

	hdrSize := 20 + len(secs)*40
	var body bytes.Buffer
	secRawPtr := make([]uint32, len(secs))
	secRelPtr := make([]uint32, len(secs))
	secNameRaw := make([][8]byte, len(secs))
	for i, s := range secs {
		if len(s.name) <= 8 {
			copy(secNameRaw[i][:], s.name)
		} else {
			off := intern(s.name)
			copy(secNameRaw[i][:], "/"+itoa(off))
		}
		if len(s.data) > 0 {
			secRawPtr[i] = uint32(hdrSize + body.Len())
			body.Write(s.data)
		}
		if len(s.relocs) > 0 {
			secRelPtr[i] = uint32(hdrSize + body.Len())
			for _, r := range s.relocs {
				var entry [10]byte
				le.PutUint32(entry[0:], r.offset)
				le.PutUint32(entry[4:], r.sym)
				le.PutUint16(entry[8:], r.typ)
				body.Write(entry[:])
			}
		}
	}

	symPtr := uint32(hdrSize + body.Len())
	var symBuf bytes.Buffer
	for _, sym := range syms {
		var entry [18]byte
		if len(sym.name) <= 8 {
			copy(entry[:8], sym.name)
		} else {
			le.PutUint32(entry[4:], intern(sym.name))
		}
		le.PutUint32(entry[8:], sym.value)
		le.PutUint16(entry[12:], uint16(sym.section))
		le.PutUint16(entry[14:], sym.typ)
		entry[16] = sym.class
		symBuf.Write(entry[:])
	}
	st := strtab.Bytes()
	le.PutUint32(st[0:], uint32(len(st)))

	var out bytes.Buffer
	var fh [20]byte
	le.PutUint16(fh[0:], machine)
	le.PutUint16(fh[2:], uint16(len(secs)))
	le.PutUint32(fh[8:], symPtr)
	le.PutUint32(fh[12:], uint32(len(syms)))
	out.Write(fh[:])
	for i, s := range secs {
		var sh [40]byte
		copy(sh[:8], secNameRaw[i][:])
		le.PutUint32(sh[16:], uint32(len(s.data)))
		le.PutUint32(sh[20:], secRawPtr[i])
		le.PutUint32(sh[24:], secRelPtr[i])
		le.PutUint16(sh[32:], uint16(len(s.relocs)))
		le.PutUint32(sh[36:], s.flags)
		out.Write(sh[:])
	}
	out.Write(body.Bytes())
	out.Write(symBuf.Bytes())
	out.Write(st)
	return out.Bytes()
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func syntheticAMD64Obj() []byte {
	// .text$mn:
	//   +0:  48 8b 05 00 00 00 00       mov rax, [rip+disp32]   (REL32 at +3)
	//   +7:  c7 05 00 00 00 00 78 56 34 12  mov dword [rip+disp32], imm32 (REL32_4 at +9, imm untouched at +13..16)
	//   +17: e8 00 00 00 00             call ext_fn             (REL32 at +18)
	//   +22: c3                         ret
	//   +23: 90 c3                      local static helper
	text := []byte{
		0x48, 0x8b, 0x05, 0, 0, 0, 0,
		0xc7, 0x05, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12,
		0xe8, 0, 0, 0, 0,
		0xc3,
		0x90, 0xc3,
	}
	rdata := make([]byte, 16)
	pdata := make([]byte, 12)
	secs := []amd64SecFixture{
		{
			name:  ".text$mn",
			flags: scnCode,
			data:  text,
			relocs: []amd64RelocFixture{
				{offset: 0, sym: 4, typ: 0},   // ABSOLUTE (no mask)
				{offset: 3, sym: 5, typ: 4},   // REL32 -> ext_val
				{offset: 9, sym: 5, typ: 8},   // REL32_4 -> ext_val (disp32 masked, imm32 not masked)
				{offset: 18, sym: 6, typ: 4},  // REL32 -> ext_fn
				{offset: 22, sym: 4, typ: 15}, // PAIR (no mask)
			},
		},
		{
			name:  ".rdata",
			flags: 0x40000040,
			data:  rdata,
			relocs: []amd64RelocFixture{
				{offset: 0, sym: 6, typ: 1},   // ADDR64 (8 bytes)
				{offset: 8, sym: 7, typ: 11},  // SECREL (4 bytes)
				{offset: 12, sym: 7, typ: 10}, // SECTION (2 bytes)
			},
		},
		{
			name:  ".pdata",
			flags: 0x40000040,
			data:  pdata,
			relocs: []amd64RelocFixture{
				{offset: 0, sym: 1, typ: 3}, // ADDR32NB -> probe_fn
				{offset: 4, sym: 1, typ: 3}, // ADDR32NB -> probe_fn
				{offset: 8, sym: 7, typ: 3}, // ADDR32NB -> $unwind
			},
		},
	}
	syms := []amd64SymFixture{
		{name: "@comp.id", value: 0x010575cf, section: -1, typ: 0, class: storageStatic},
		{name: "probe_fn_long_name", value: 0, section: 1, typ: typeFunction, class: storageExtern},
		{name: "local_fn", value: 23, section: 1, typ: typeFunction, class: storageStatic},
		{name: "ext_unused", value: 0, section: 0, typ: 0, class: storageExtern},
		{name: ".text$mn", value: 0, section: 1, typ: 0, class: storageStatic},
		{name: "ext_val", value: 0, section: 0, typ: 0, class: storageExtern},
		{name: "ext_fn", value: 0, section: 0, typ: typeFunction, class: storageExtern},
		{name: "$unwind", value: 0, section: 2, typ: 0, class: storageStatic},
	}
	return buildAMD64Obj(machineAMD64, secs, syms)
}

func TestParseAMD64FunctionsAndRelocations(t *testing.T) {
	raw := syntheticAMD64Obj()
	obj, err := ParseAMD64(raw)
	if err != nil {
		t.Fatal(err)
	}
	if obj.Format != "coff" || obj.CompID != 0x010575cf {
		t.Fatalf("format=%q compID=%#x", obj.Format, obj.CompID)
	}
	if len(obj.Segments) != 3 {
		t.Fatalf("segments=%d, want 3", len(obj.Segments))
	}
	if !obj.Segments[0].Code || obj.Segments[1].Code || obj.Segments[2].Code {
		t.Fatalf("code flags wrong: %v %v %v", obj.Segments[0].Code, obj.Segments[1].Code, obj.Segments[2].Code)
	}

	fn, err := obj.Find("probe_fn_long_name")
	if err != nil {
		t.Fatal(err)
	}
	// Masked ranges: [3..6] (REL32), [9..12] (REL32_4), [18..21] (REL32). Trailing imm32 [13..16] stays unmasked.
	for i, m := range fn.Mask {
		want := (i >= 3 && i < 7) || (i >= 9 && i < 13) || (i >= 18 && i < 22)
		if m != want {
			t.Errorf("code mask[%d] = %v, want %v", i, m, want)
		}
	}
	if len(fn.Fixups) != 3 {
		t.Fatalf("fixups = %+v, want 3", fn.Fixups)
	}
	for _, fx := range fn.Fixups {
		if !fx.Relative || fx.Width != 4 {
			t.Errorf("expected 4-byte relative fixup, got %+v", fx)
		}
	}
	if fn.Fixups[0].Symbol != "ext_val" || fn.Fixups[1].Symbol != "ext_val" || fn.Fixups[2].Symbol != "ext_fn" {
		t.Errorf("unexpected fixup symbols: %+v", fn.Fixups)
	}

	// .rdata: ADDR64 (0..7), SECREL (8..11), SECTION (12..13).
	rdata := obj.Segments[1]
	for i, m := range rdata.Mask {
		want := i < 14
		if m != want {
			t.Errorf(".rdata mask[%d] = %v, want %v", i, m, want)
		}
	}
	if len(rdata.Fixups) != 3 || rdata.Fixups[0].Width != 8 || rdata.Fixups[0].Relative ||
		rdata.Fixups[1].Width != 4 || rdata.Fixups[1].TargetSegment != 2 ||
		rdata.Fixups[2].Width != 2 || rdata.Fixups[2].TargetSegment != 2 {
		t.Errorf(".rdata fixups = %+v", rdata.Fixups)
	}

	// .pdata: three 4-byte ADDR32NB (non-relative) fixups.
	pdata := obj.Segments[2]
	if len(pdata.Fixups) != 3 {
		t.Fatalf(".pdata fixups = %+v", pdata.Fixups)
	}
	for _, fx := range pdata.Fixups {
		if fx.Relative || fx.Width != 4 {
			t.Errorf(".pdata fixup = %+v, want 4-byte non-relative", fx)
		}
	}

	local, err := obj.Find("local_fn")
	if err != nil || !bytes.Equal(local.Bytes, []byte{0x90, 0xc3}) {
		t.Fatalf("local_fn = %+v, %v", local, err)
	}
	if _, err := obj.Find("$unwind"); !errors.Is(err, object.ErrNotFound) {
		t.Fatalf("static label $unwind should not be a function: %v", err)
	}
}

func TestParseAMD64Rel32Variants(t *testing.T) {
	// REL32 through REL32_5 (types 4..9) must all be 4-byte relative fixups.
	for typ := uint16(4); typ <= 9; typ++ {
		code := make([]byte, 16)
		raw := buildAMD64Obj(machineAMD64,
			[]amd64SecFixture{{name: ".text", flags: scnCode, data: code, relocs: []amd64RelocFixture{{offset: 2, sym: 1, typ: typ}}}},
			[]amd64SymFixture{
				{name: "f", value: 0, section: 1, typ: typeFunction, class: storageExtern},
				{name: "g", value: 0, section: 0, typ: 0, class: storageExtern},
			},
		)
		obj, err := ParseAMD64(raw)
		if err != nil {
			t.Fatalf("type %d: %v", typ, err)
		}
		f, err := obj.Find("f")
		if err != nil {
			t.Fatalf("type %d: %v", typ, err)
		}
		if len(f.Fixups) != 1 || f.Fixups[0].Width != 4 || !f.Fixups[0].Relative || f.Fixups[0].Offset != 2 {
			t.Fatalf("type %d: fixups = %+v", typ, f.Fixups)
		}
		for i, m := range f.Mask {
			if want := i >= 2 && i < 6; m != want {
				t.Fatalf("type %d: mask[%d] = %v, want %v", typ, i, m, want)
			}
		}
	}
}

func TestParseAMD64Refusals(t *testing.T) {
	raw := syntheticAMD64Obj()

	// Parse (i386) must reject AMD64 objects.
	if _, err := Parse(raw); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "i386") {
		t.Errorf("Parse(amd64): got %v", err)
	}

	// ParseAMD64 must reject i386 objects.
	i386Obj := bytes.Clone(raw)
	binary.LittleEndian.PutUint16(i386Obj, machineI386)
	if _, err := ParseAMD64(i386Obj); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "AMD64") {
		t.Errorf("ParseAMD64(i386): got %v", err)
	}

	// Unknown relocation type must be refused.
	badRel := buildAMD64Obj(machineAMD64,
		[]amd64SecFixture{{name: ".text", flags: scnCode, data: make([]byte, 8), relocs: []amd64RelocFixture{{offset: 0, sym: 0, typ: 99}}}},
		[]amd64SymFixture{{name: "f", value: 0, section: 1, typ: typeFunction, class: storageExtern}},
	)
	if _, err := ParseAMD64(badRel); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unknown reloc: got %v", err)
	}

	// Big-object and import records are refused.
	rec := make([]byte, 64)
	rec[2], rec[3] = 0xff, 0xff
	if _, err := ParseAMD64(rec); !errors.Is(err, ErrUnsupported) {
		t.Errorf("import record: got %v", err)
	}
	rec[4] = 2
	if _, err := ParseAMD64(rec); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "bigobj") {
		t.Errorf("bigobj: got %v", err)
	}
}

func TestParseAMD64EveryTruncationIsAnError(t *testing.T) {
	raw := syntheticAMD64Obj()
	for n := 0; n < len(raw); n++ {
		if _, err := ParseAMD64(raw[:n]); err == nil {
			t.Fatalf("a %d-byte prefix of a %d-byte AMD64 object parsed without error", n, len(raw))
		}
	}
}

func TestParseAMD64EveryByteFlipIsSafe(t *testing.T) {
	raw := syntheticAMD64Obj()
	for i := range raw {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			bad := bytes.Clone(raw)
			bad[i] ^= x
			_, _ = ParseAMD64(bad)
		}
	}
}
