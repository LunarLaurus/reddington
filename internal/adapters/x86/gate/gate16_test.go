package gate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/omf"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// The function at 1:0010 of a three-segment program (code, DGROUP, a far data segment):
//
//	dec word [static]      ff 0e 00 01   a static of the module, in DGROUP at 0x0100
//	mov ax, [_near]        a1 34 01      a public in DGROUP at 0x0134
//	mov es, [selector]     8e 06 e2 00   the module's CONST word at DGROUP 0x00e2 holds the selector of segment 3
//	mov es:[_far], ax      26 a3 10 00   a public of segment 3 at 0x0010
//	call far _callee       9a 40 00 ..   1:0040; the linker wrote the offset, the loader writes the segment
//	retf                   cb
var code16 = []byte{0xff, 0x0e, 0x00, 0x01, 0xa1, 0x34, 0x01, 0x8e, 0x06, 0xe2, 0x00, 0x26, 0xa3, 0x10, 0x00,
	0x9a, 0x40, 0x00, 0x00, 0x00, 0xcb}

func program16(callSegReloc bool) []byte {
	seg1 := make([]byte, 0x80)
	copy(seg1[0x10:], code16)
	var relocs []fx.NEReloc
	if callSegReloc {
		relocs = append(relocs, fx.NEReloc{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0x10 + 18},
			Target1: 1})
	}
	return fx.NE([]fx.NESegment{
		{Code: true, Data: seg1, Relocs: relocs},
		{Data: make([]byte, 0x200), Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe2}, Target1: 3},
		}},
		{Data: make([]byte, 0x20)},
	}, nil, nil, nil)
}

func module16() fx.Module16 {
	return fx.Module16{
		Name: "F",
		Code: []byte{0xff, 0x0e, 0, 0, 0xa1, 0, 0, 0x8e, 0x06, 0, 0, 0x26, 0xa3, 0, 0, 0x9a, 0, 0, 0, 0, 0xcb},
		Refs: []fx.Ref16{
			{Offset: 2, Loc: fx.OMFOffset16, Segment: "_BSS"},
			{Offset: 5, Loc: fx.OMFOffset16, Symbol: "_near"},
			{Offset: 9, Loc: fx.OMFOffset16, Segment: "CONST"},
			{Offset: 13, Loc: fx.OMFOffset16, Symbol: "_far"},
			{Offset: 16, Loc: fx.OMFPointer16, Symbol: "_callee"},
		},
		Const:     []byte{0, 0},
		ConstRefs: []fx.Ref16{{Offset: 0, Loc: fx.OMFSegment, Symbol: "_far"}},
		BSS:       2,
	}
}

func symbols16() map[string]uint32 {
	return map[string]uint32{"_near": 2<<16 | 0x134, "_far": 3<<16 | 0x10, "_callee": 1<<16 | 0x40, "_F": 1<<16 | 0x10}
}

func workspace16(t *testing.T, program []byte) Config {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "c7", "toolset"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("SIMANTW.EXE", program, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("f.c", []byte("void __far F(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{
		Target: "SIMANTW.EXE", CompilerDir: filepath.ToSlash(filepath.Join(dir, "c7")), Compiler: "msc-7.0",
		Function: Function{Name: "F", Symbol: "_F", Source: "f.c", AddressText: "1:0010", Address: 1<<16 | 0x10,
			Size: len(code16), Flags: "/AM /G2 /Ox /Gs"},
		Symbols: symbols16(),
	}
}

func check16Verdict(t *testing.T, cfg Config, m fx.Module16) (Verdict, *stubRunner) {
	t.Helper()
	stub := &stubRunner{object: fx.OMF16(m)}
	v, err := Check(context.Background(), cfg, stub)
	if err != nil {
		t.Fatal(err)
	}
	return v, stub
}

func TestSixteenBitSameResolvesEveryReference(t *testing.T) {
	cfg := workspace16(t, program16(true))
	v, stub := check16Verdict(t, cfg, module16())
	if !v.Same || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	if v.Resolved != 4 || v.SelfSegment != 1 || v.DataBytes != 2 {
		t.Errorf("resolved %d (want 4: _near, _far, _callee's offset and segment), self %d (the static), data %d (the "+
			"selector word): %s", v.Resolved, v.SelfSegment, v.DataBytes, v.Reason)
	}
	if !strings.Contains(v.Reason, "1:0010") {
		t.Errorf("reason %q does not name the address", v.Reason)
	}
	for _, a := range stub.args {
		if strings.HasPrefix(a, "/Fo") && (filepath.IsAbs(strings.TrimPrefix(a, "/Fo")) || strings.Contains(a, ":")) {
			t.Errorf("the object path %q is not relative to the current directory", a)
		}
	}
	if left, _ := filepath.Glob(".x86gate-*"); len(left) != 0 {
		t.Errorf("the compile directory %v is left behind", left)
	}
}

func TestSixteenBitWrongReferencesAreDifferent(t *testing.T) {
	cases := map[string]func(map[string]uint32){
		"a near global at another offset":    func(s map[string]uint32) { s["_near"] = 2<<16 | 0x136 },
		"a far global at another offset":     func(s map[string]uint32) { s["_far"] = 3<<16 | 0x12 },
		"a far global in another segment":    func(s map[string]uint32) { s["_far"] = 2<<16 | 0x10 },
		"a call to another function":         func(s map[string]uint32) { s["_callee"] = 1<<16 | 0x42 },
		"a call into another segment":        func(s map[string]uint32) { s["_callee"] = 3<<16 | 0x40 },
		"a static where a public lives":      func(s map[string]uint32) { s["_other"] = 2<<16 | 0x100 },
		"a near global in a far segment":     func(s map[string]uint32) { s["_near"] = 3<<16 | 0x134 },
		"a far call to a data segment's sym": func(s map[string]uint32) { s["_callee"] = 2<<16 | 0x40 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := workspace16(t, program16(true))
			change(cfg.Symbols)
			v, _ := check16Verdict(t, cfg, module16())
			if v.Same {
				t.Errorf("SAME: %s", v.Reason)
			}
			t.Log(v.Reason)
		})
	}
}

func TestSixteenBitUnknownSymbolIsMasked(t *testing.T) {
	cfg := workspace16(t, program16(true))
	delete(cfg.Symbols, "_near")
	v, _ := check16Verdict(t, cfg, module16())
	if v.Same || v.Masked != 2 {
		t.Fatalf("verdict %+v", v)
	}
	cfg.MaxMasked = 2
	if v, _ := check16Verdict(t, cfg, module16()); !v.Same || v.Masked != 2 {
		t.Fatalf("with two masked bytes allowed: %+v", v)
	}
}

func TestSixteenBitARelocationTheObjectDoesNotHaveIsADifference(t *testing.T) {
	cfg := workspace16(t, program16(true))
	m := module16()
	m.Code[16], m.Code[17] = 0x40, 0x00 // the object calls a fixed address: no fixup, but the program relocates the segment
	m.Refs = m.Refs[:4]
	if v, _ := check16Verdict(t, cfg, m); v.Same {
		t.Errorf("SAME: %s", v.Reason)
	}
}

func TestSixteenBitCallWithoutTheSegmentRelocationIsDifferent(t *testing.T) {
	cfg := workspace16(t, program16(false))
	if v, _ := check16Verdict(t, cfg, module16()); v.Same {
		t.Errorf("SAME without the loader's segment relocation: %s", v.Reason)
	}
}

// farStatic is "static int __far x; x = ax;": the selector of the module's far data segment comes from a CONST word the
// loader fills (DGROUP 0x00e2, segment 3 here), and the offset of x inside that segment is a constant (0x0010).
func farStatic(selectorSegment uint16, farPublic bool) (Config, fx.Module16, func(*testing.T) Verdict) {
	code := []byte{0x8e, 0x06, 0xe2, 0x00, 0x26, 0xa3, 0x10, 0x00, 0xcb}
	seg1 := make([]byte, 0x40)
	copy(seg1[0x10:], code)
	prog := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1},
		{Data: make([]byte, 0x200), Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe2}, Target1: selectorSegment},
		}},
		{Data: make([]byte, 0x20)},
	}, nil, nil, nil)
	m := fx.Module16{
		Name: "F", Code: []byte{0x8e, 0x06, 0, 0, 0x26, 0xa3, 0, 0, 0xcb},
		Refs:  []fx.Ref16{{Offset: 2, Loc: fx.OMFOffset16, Segment: "CONST"}, {Offset: 6, Loc: fx.OMFOffset16, Segment: "FAR"}},
		Const: []byte{0, 0}, ConstRefs: []fx.Ref16{{Offset: 0, Loc: fx.OMFSegment, Segment: "FAR"}}, FarBSS: 2,
	}
	return Config{}, m, func(t *testing.T) Verdict {
		cfg := workspace16(t, prog)
		cfg.Function.Size = len(code)
		cfg.Symbols = map[string]uint32{"_F": 1<<16 | 0x10}
		if farPublic {
			cfg.Symbols["_other"] = 3<<16 | 0x10
		}
		v, _ := check16Verdict(t, cfg, m)
		return v
	}
}

func TestSixteenBitFarStaticIsResolvedThroughItsSelector(t *testing.T) {
	_, _, run := farStatic(3, false)
	if v := run(t); !v.Same || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	for name, run := range map[string]func(*testing.T) Verdict{
		"the selector names DGROUP":             func(t *testing.T) Verdict { _, _, r := farStatic(2, false); return r(t) },
		"the selector names a code segment":     func(t *testing.T) Verdict { _, _, r := farStatic(1, false); return r(t) },
		"a public lives where the static would": func(t *testing.T) Verdict { _, _, r := farStatic(3, true); return r(t) },
	} {
		t.Run(name, func(t *testing.T) {
			v := run(t)
			if v.Same {
				t.Errorf("SAME: %s", v.Reason)
			}
			t.Log(v.Reason)
		})
	}
}

// imported is "MessageBeep(0);": a far call to MESSAGEBEEP, which the program relocates to USER ordinal 104. The program's
// call holds the relocation chain's end (0000:ffff), not an address.
func imported(t *testing.T, imports map[string]omf.Import) Verdict {
	t.Helper()
	at := 0x10
	code := []byte{0x6a, 0x00, 0x9a, 0xff, 0xff, 0x00, 0x00, 0xcb}
	seg1 := make([]byte, 0x40)
	copy(seg1[at:], code)
	prog := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1, Relocs: []fx.NEReloc{
			{Source: fx.NESourcePointer, Flags: fx.NETargetOrdinal, Sites: []uint16{uint16(at + 3)}, Target1: 1, Target2: 104},
		}},
		{Data: make([]byte, 0x10)},
	}, nil, []string{"USER", "KERNEL"}, nil)
	cfg := workspace16(t, prog)
	cfg.Function.Size = len(code)
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | uint32(at)}
	cfg.Imports = imports
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F",
		Code: []byte{0x6a, 0x00, 0x9a, 0, 0, 0, 0, 0xcb},
		Refs: []fx.Ref16{{Offset: 3, Loc: fx.OMFPointer16, Symbol: "MESSAGEBEEP"}}})
	return v
}

func TestSixteenBitACallIntoWindowsIsResolvedThroughTheImportLibrary(t *testing.T) {
	v := imported(t, map[string]omf.Import{"MESSAGEBEEP": {Module: "USER", Ordinal: 104}})
	if !v.Same || v.Masked != 0 || v.Resolved != 1 {
		t.Fatalf("verdict %+v", v)
	}
	for name, imp := range map[string]omf.Import{
		"another ordinal": {Module: "USER", Ordinal: 105},
		"another module":  {Module: "KERNEL", Ordinal: 104},
		"by name":         {Module: "USER", Name: "MESSAGEBEEP"},
	} {
		t.Run(name, func(t *testing.T) {
			v := imported(t, map[string]omf.Import{"MESSAGEBEEP": imp})
			if v.Same || !strings.Contains(v.Reason, "MESSAGEBEEP") {
				t.Errorf("verdict %+v", v)
			}
			t.Log(v.Reason)
		})
	}
	// Without the import library the call cannot be placed: masked, so not SAME at --max-masked 0.
	if v := imported(t, nil); v.Same || v.Masked != 4 {
		t.Errorf("no import library: %+v", v)
	}
}

// translated is "f(0);" calling f in the same segment. The object holds call far (9a); Microsoft's linker rewrote it to
// nop; push cs; call near (90 0e e8), the same five bytes, so the program holds no relocation for it.
func translated(t *testing.T, callee uint32) Verdict {
	t.Helper()
	at := 0x10
	rel := 0x40 - (at + 7) // call near at 1:0014, next instruction at 1:0017
	code := []byte{0x6a, 0x00, 0x90, 0x0e, 0xe8, byte(rel), byte(rel >> 8), 0x83, 0xc4, 0x02, 0xcb}
	seg1 := make([]byte, 0x80)
	copy(seg1[at:], code)
	prog := fx.NE([]fx.NESegment{{Code: true, Data: seg1}, {Data: make([]byte, 0x10)}, {Code: true, Data: make([]byte, 0x80)}},
		nil, nil, nil)
	cfg := workspace16(t, prog)
	cfg.Function.Size = len(code)
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | uint32(at), "_callee": callee}
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F",
		Code: []byte{0x6a, 0x00, 0x9a, 0, 0, 0, 0, 0x83, 0xc4, 0x02, 0xcb},
		Refs: []fx.Ref16{{Offset: 3, Loc: fx.OMFPointer16, Symbol: "_callee"}}})
	return v
}

func TestSixteenBitAFarCallTheLinkerMadeNearIsResolved(t *testing.T) {
	if v := translated(t, 1<<16|0x40); !v.Same || v.Masked != 0 || v.Resolved != 1 {
		t.Fatalf("verdict %+v", v)
	}
	for name, callee := range map[string]uint32{"another function": 1<<16 | 0x42, "another segment": 3<<16 | 0x40} {
		t.Run(name, func(t *testing.T) {
			v := translated(t, callee)
			if v.Same {
				t.Errorf("SAME: %s", v.Reason)
			}
			t.Log(v.Reason)
		})
	}
}

// Two far globals, each reached through its selector word in CONST. One source file holds one function, so its CONST
// holds only its own two words, while the original module's CONST held other functions' words between them: the
// program's words are at DGROUP 0x00e2 and 0x00f0, and 0x00e4 is some other function's selector.
func TestSixteenBitEachDataItemIsComparedAlone(t *testing.T) {
	code := []byte{0x8e, 0x06, 0xe2, 0x00, 0x26, 0xa3, 0x10, 0x00, 0x8e, 0x06, 0xf0, 0x00, 0x26, 0xa3, 0x12, 0x00, 0xcb}
	seg1 := make([]byte, 0x40)
	copy(seg1[0x10:], code)
	prog := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1},
		{Data: make([]byte, 0x200), Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe2}, Target1: 3},
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe4}, Target1: 4},
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xf0}, Target1: 3},
		}},
		{Data: make([]byte, 0x20)},
		{Data: make([]byte, 0x20)},
	}, nil, nil, nil)
	cfg := workspace16(t, prog)
	cfg.Function.Size = len(code)
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | 0x10, "_a": 3<<16 | 0x10, "_b": 3<<16 | 0x12}
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F",
		Code: []byte{0x8e, 0x06, 0, 0, 0x26, 0xa3, 0, 0, 0x8e, 0x06, 2, 0, 0x26, 0xa3, 0, 0, 0xcb},
		Refs: []fx.Ref16{{Offset: 2, Loc: fx.OMFOffset16, Segment: "CONST"}, {Offset: 6, Loc: fx.OMFOffset16, Symbol: "_a"},
			{Offset: 10, Loc: fx.OMFOffset16, Segment: "CONST"}, {Offset: 14, Loc: fx.OMFOffset16, Symbol: "_b"}},
		Const:     []byte{0, 0, 0, 0},
		ConstRefs: []fx.Ref16{{Offset: 0, Loc: fx.OMFSegment, Symbol: "_a"}, {Offset: 2, Loc: fx.OMFSegment, Symbol: "_b"}},
	})
	if !v.Same || v.Masked != 0 || v.DataBytes != 4 {
		t.Fatalf("verdict %+v", v)
	}
}

func TestDSRelativeFieldsAreFoundPastPrefixesAndImmediates(t *testing.T) {
	code := []byte{
		0xff, 0x0e, 0x0a, 0x15, // 0: dec word [0x150a]                 field at 2, DS
		0x83, 0x3e, 0x0a, 0x15, 0xff, // 4: cmp word [0x150a], -1       field at 6, DS (byte immediate after)
		0xc7, 0x06, 0x0a, 0x15, 0xff, 0xff, // 9: mov word [0x150a], -1 field at 11, DS (word immediate after)
		0xa1, 0x34, 0x01, // 15: mov ax, [0x0134]                       field at 16, DS
		0x26, 0xa3, 0x10, 0x00, // 18: mov es:[0x0010], ax              field at 20, ES: not DS
		0x8b, 0x46, 0x06, // 22: mov ax, [bp+6]                         SS, no 2-byte field
		0xb8, 0x34, 0x12, // 25: mov ax, 0x1234                         an immediate, not memory
		0xcb,
	}
	got := dsRelative(code)
	for _, at := range []int{2, 6, 11, 16} {
		if !got[at] {
			t.Errorf("field at %d is not DS-relative", at)
		}
	}
	for _, at := range []int{20, 24, 26} {
		if got[at] {
			t.Errorf("field at %d taken as DS-relative", at)
		}
	}
}

func TestTheProfileMustBuildTheTargetsKindOfProgram(t *testing.T) {
	cfg := workspace16(t, program16(true))
	ev, err := CheckEvidence(cfg.Target, "msc-7.0", "")
	if err != nil || ev.Checked || !strings.Contains(ev.Line, "16-bit") {
		t.Errorf("msc-7.0 on a 16-bit program: %+v, %v", ev, err)
	}
	if _, err := CheckEvidence(cfg.Target, "msvc-5.0-sp3", ""); err == nil {
		t.Error("a 32-bit profile on a 16-bit program was accepted")
	}
	if err := os.WriteFile("pe.exe", fx.PE(0x400000, []byte{0xc3}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckEvidence("pe.exe", "msc-7.0", ""); err == nil {
		t.Error("the 16-bit profile on a PE program was accepted")
	}
}

func TestAMapsymFileGivesSegmentOffsetSymbols(t *testing.T) {
	t.Chdir(t.TempDir())
	raw := fx.MapSym([]fx.SymSegment{{Number: 1, Name: "F_TEXT", Symbols: map[string]uint16{"_F": 0x10}},
		{Number: 2, Name: "DGROUP", Symbols: map[string]uint16{"_near": 0x134}}})
	if err := os.WriteFile("P.SYM", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	syms, err := LoadMapSym("P.SYM", "")
	if err != nil {
		t.Fatal(err)
	}
	if syms["_F"] != 1<<16|0x10 || syms["_near"] != 2<<16|0x134 || len(syms) != 2 {
		t.Errorf("symbols %v", syms)
	}
	if _, err := LoadMapSym("P.SYM", strings.Repeat("0", 64)); err == nil {
		t.Error("a pin that does not match was accepted")
	}
}

func TestASegmentOffsetHeaderIsAHeader(t *testing.T) {
	src := []byte("// 2:59cc MATCH flags=/AM /G2 /Ox /Gs size=24 behind=2\nint __far f(void) { return 0; }\n")
	if i, n, ok := HeaderOrdinal(src, 2<<16|0x59cc); !ok || i != 1 || n != 1 {
		t.Errorf("ordinal %d of %d, found %v", i, n, ok)
	}
	if _, _, ok := HeaderOrdinal(src, 0x59cc); ok {
		t.Error("the offset alone matched a segment:offset header")
	}
	if s := HeaderState(src); s != "MATCH" {
		t.Errorf("state %q", s)
	}
	if n, ok, err := HeaderBehind(src, 2<<16|0x59cc); err != nil || !ok || n != 2 {
		t.Errorf("behind %d %v %v", n, ok, err)
	}
	if flags, ok, err := HeaderFlagsFor(src, "msc-7.0", ""); err != nil || !ok || flags != "/AM /G2 /Ox /Gs" {
		t.Errorf("flags %q %v %v", flags, ok, err)
	}
	if size, ok, err := HeaderSize(src); err != nil || !ok || size != 24 {
		t.Errorf("size %d %v %v", size, ok, err)
	}
}

func TestASegmentOffsetAddressIsRead(t *testing.T) {
	list, err := ParseFunctions([]byte("[[function]]\nname = \"F\"\nsource = \"f.c\"\naddress = \"1:0010\"\nsize = 21\n" +
		"flags = \"/AM\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if list[0].Address != 1<<16|0x10 || !list[0].Segmented() {
		t.Errorf("address %#x", list[0].Address)
	}
	for _, bad := range []string{"0:0010", "1:10000", "x:10", "1:", "65536:0"} {
		_, err := ParseFunctions([]byte("[[function]]\nname = \"F\"\nsource = \"f.c\"\naddress = \"" + bad + "\"\nsize = 1\n"))
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A static indexed from below its start, as in "table[i - 4]", has a displacement that wraps at 64 KiB. Both uses
// place the segment at the same address. Two uses that place it 64 KiB apart (the same address) agree; two that
// place it 2 bytes apart do not.
func TestSixteenBitStaticBaseWrapsAt64K(t *testing.T) {
	run := func(second byte) Verdict {
		code := []byte{0xa1, 0xf8, 0x00, 0xa1, second, 0x01, 0xcb}
		seg1 := make([]byte, 0x40)
		copy(seg1[0x10:], code)
		cfg := workspace16(t, fx.NE([]fx.NESegment{{Code: true, Data: seg1}, {Data: make([]byte, 0x200)}}, nil, nil, nil))
		cfg.Function.Size = len(code)
		cfg.Symbols = map[string]uint32{"_F": 1<<16 | 0x10}
		v, _ := check16Verdict(t, cfg, fx.Module16{
			Name: "F", Code: []byte{0xa1, 0xf8, 0xff, 0xa1, 0x02, 0x00, 0xcb},
			Refs: []fx.Ref16{{Offset: 1, Loc: fx.OMFOffset16, Segment: "_BSS"}, {Offset: 4, Loc: fx.OMFOffset16, Segment: "_BSS"}},
			BSS:  4,
		})
		return v
	}
	if v := run(0x02); !v.Same || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	if v := run(0x04); v.Same {
		t.Errorf("SAME with two different bases: %s", v.Reason)
	}
}

// hugeStep is "add ax,__AHINCR": the loader writes Windows' selector step, an imported constant, into the immediate.
func hugeStep(t *testing.T, ordinal uint16, added byte) Verdict {
	t.Helper()
	at := 0x10
	seg1 := make([]byte, 0x40)
	copy(seg1[at:], []byte{0x05, 0xff, 0xff, 0xcb})
	prog := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1, Relocs: []fx.NEReloc{
			{Source: fx.NESourceOffset, Flags: fx.NETargetOrdinal, Sites: []uint16{uint16(at + 1)}, Target1: 1, Target2: 114},
		}},
		{Data: make([]byte, 0x10)},
	}, nil, []string{"KERNEL"}, nil)
	cfg := workspace16(t, prog)
	cfg.Function.Size = 4
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | uint32(at)}
	cfg.Imports = map[string]omf.Import{"__AHINCR": {Module: "KERNEL", Ordinal: ordinal}}
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F", Code: []byte{0x05, added, 0, 0xcb},
		Refs: []fx.Ref16{{Offset: 1, Loc: fx.OMFOffset16, Symbol: "__AHINCR"}}})
	return v
}

func TestSixteenBitAnImportedConstantIsResolved(t *testing.T) {
	if v := hugeStep(t, 114, 0); !v.Same || v.Masked != 0 || v.Resolved != 1 {
		t.Fatalf("verdict %+v", v)
	}
	if v := hugeStep(t, 113, 0); v.Same || !strings.Contains(v.Reason, "__AHINCR") {
		t.Errorf("another ordinal: %+v", v)
	}
	// The program's bytes at the site are the loader's, so a value the object adds to the constant cannot be checked.
	if v := hugeStep(t, 114, 1); v.Same {
		t.Errorf("a value added to the constant: %+v", v)
	}
}

// loadsDGroup is "mov ax,DGROUP": a segment fixup to the group, where the program loads segment selector's selector.
func loadsDGroup(t *testing.T, selector uint16) Verdict {
	t.Helper()
	at := 0x10
	seg1 := make([]byte, 0x40)
	copy(seg1[at:], []byte{0xb8, 0xff, 0xff, 0xcb})
	data := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1, Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{uint16(at + 1)}, Target1: selector},
		}},
		{Data: make([]byte, 0x10)},
		{Data: make([]byte, 0x10)},
	}, nil, nil, nil)
	data[0x40+0x0e] = 2 // the automatic data segment
	cfg := workspace16(t, data)
	cfg.Function.Size = 4
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | uint32(at)}
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F", Code: []byte{0xb8, 0, 0, 0xcb},
		Refs: []fx.Ref16{{Offset: 1, Loc: fx.OMFSegment, Group: "DGROUP"}}})
	return v
}

func TestSixteenBitDGroupsSelectorIsResolved(t *testing.T) {
	if v := loadsDGroup(t, 2); !v.Same || v.Masked != 0 || v.Resolved != 1 {
		t.Fatalf("verdict %+v", v)
	}
	if v := loadsDGroup(t, 3); v.Same || !strings.Contains(v.Reason, "DGROUP") {
		t.Errorf("another segment's selector: %+v", v)
	}
}

// ownJump is "jmp L" forward, which MASM leaves as a fixup against the module's own code: the bytes hold L's offset and
// the program the distance to it.
func ownJump(t *testing.T, rel byte) Verdict {
	t.Helper()
	at := 0x10
	seg1 := make([]byte, 0x40)
	copy(seg1[at:], []byte{0xe9, rel, 0x00, 0x90, 0x90, 0xcb})
	prog := fx.NE([]fx.NESegment{{Code: true, Data: seg1}, {Data: make([]byte, 0x10)}}, nil, nil, nil)
	cfg := workspace16(t, prog)
	cfg.Function.Size = 6
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | uint32(at)}
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F", Code: []byte{0xe9, 5, 0, 0x90, 0x90, 0xcb},
		Refs: []fx.Ref16{{Offset: 1, Loc: fx.OMFOffset16, Segment: "F_TEXT", Relative: true}}})
	return v
}

func TestSixteenBitAJumpFixedUpAgainstOwnCodeIsResolved(t *testing.T) {
	if v := ownJump(t, 2); !v.Same || v.Masked != 0 || v.Resolved != 1 {
		t.Fatalf("verdict %+v", v)
	}
	if v := ownJump(t, 1); v.Same {
		t.Errorf("another target: %+v", v)
	}
}
