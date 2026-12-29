package gate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// The tables below follow the shape of a Borland exception-frame table: a 16-byte header whose first word is a pointer to a
// type descriptor, then a table of 28 literal bytes and a pointer back to the start of the same data segment. The code loads
// the address of the table, which is at offset 0x10 of the module's _DATA.

const tableOffset = 0x10

// tableData is the module's _DATA bytes: pointer to "@$xt$T" at 0, literal header, literal table, pointer to _DATA+0 at 44.
func tableData() []byte {
	d := make([]byte, 48)
	copy(d[4:16], "header-bytes")
	for i := 16; i < 44; i++ {
		d[i] = byte(0xa0 + i)
	}
	return d
}

var tableRefs = []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T"}, {Offset: 44, Segment: "_DATA"}}

// tableImage is the data the target holds at 0x402000 when the segment is linked at base 0x402000 and the descriptor at
// 0x404000: the object's literals, the descriptor pointer and the pointer to the start of the segment.
func tableImage() []byte {
	d := tableData()
	copy(d[0:4], le32(0x404000))
	copy(d[44:48], le32(0x402000))
	return d
}

// loadTable is `mov eax, <table>; ret` for a table at offset off of _DATA.
func loadTable(operand uint32) []byte { return cat([]byte{0xb8}, le32(operand), []byte{0xc3}) }

var tableCode = []x86fixture.SelfRef{{Offset: 1, Segment: "_DATA"}}

// tableCheck runs the gate on `mov eax, table; ret` with the module's data, against a target with the given text and data
// sections (text at 0x401000, data at 0x402000).
func tableCheck(t *testing.T, code []byte, refs []x86fixture.SelfRef, mod *x86fixture.Module, text, data []byte,
	syms map[string]uint32, maxMasked int) Verdict {
	t.Helper()
	cfg := workspace(t, text, "int f() { return 0; }")
	if err := os.WriteFile("target.exe", x86fixture.PEWithData(0x400000, text, data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size, cfg.Symbols, cfg.MaxMasked = len(code), syms, maxMasked
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: code, SelfRefs: refs}}, mod)
	v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return v
}

func tableModule() *x86fixture.Module { return &x86fixture.Module{Data: tableData(), Refs: tableRefs} }

var tableSyms = map[string]uint32{"@$xt$T": 0x404000}

func TestAnExceptionTableIsComparedByContent(t *testing.T) {
	v := tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x402010), tableImage(), tableSyms, 0)
	if !v.Same || v.Masked != 0 || v.DataBytes != 48 || !strings.Contains(v.Reason, "48 data-table bytes checked") {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestACollectorWalksOnAfterAFaultAndKeepsTheVerdict(t *testing.T) {
	// The first literal byte of the table differs. The descriptor the map lacks is only reached after it, through the
	// pointer back at the table's end.
	img := tableImage()
	img[16] ^= 1
	plain := tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x402010), img, nil, 0)
	cfg := workspace(t, loadTable(0x402010), "int f() { return 0; }")
	if err := os.WriteFile("target.exe", x86fixture.PEWithData(0x400000, loadTable(0x402010), img), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size = len(loadTable(tableOffset))
	cfg.Suggestions = &Suggestions{}
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: loadTable(tableOffset), SelfRefs: tableCode}}, tableModule())
	collected, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Same || collected.Same || collected.Reason != plain.Reason {
		t.Fatalf("verdicts: %+v without a collector, %+v with one", plain, collected)
	}
	if got, want := cfg.Suggestions.Lines(), []string{"SUGGEST @$xt$T 0x00404000"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

func TestAChangedByteOfTheTableIsDifferent(t *testing.T) {
	for name, at := range map[string]int{
		"first literal byte of the table": 16, "last literal byte of the table": 43,
		"a byte of the header, reached through the pointer back": 7,
	} {
		img := tableImage()
		img[at] ^= 1
		v := tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x402010), img, tableSyms, 0)
		if v.Same || !strings.Contains(v.Reason, "data table") {
			t.Errorf("%s: %+v", name, v)
		}
	}
	// A pointer inside the table that goes to the wrong place.
	img := tableImage()
	copy(img[44:48], le32(0x402004))
	v := tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x402010), img, tableSyms, 0)
	if v.Same || !strings.Contains(v.Reason, "data table") {
		t.Errorf("a pointer back to the wrong place: %+v", v)
	}
	// The descriptor pointer names another address than the map's.
	img = tableImage()
	copy(img[0:4], le32(0x404010))
	v = tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x402010), img, tableSyms, 0)
	if v.Same || !strings.Contains(v.Reason, "@$xt$T") {
		t.Errorf("a descriptor pointer that disagrees with the map: %+v", v)
	}
}

func TestAFixupInsideTheTableThatIsNotResolvedCountsAsMasked(t *testing.T) {
	text, img := loadTable(0x402010), tableImage()
	v := tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), text, img, nil, 0)
	if v.Same || v.Masked != 4 || !strings.Contains(v.Reason, "4 masked bytes exceed the limit of 0") {
		t.Fatalf("an unresolved descriptor with --max-masked 0: %+v", v)
	}
	v = tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), text, img, nil, 4)
	if !v.Same || v.Masked != 4 || v.DataBytes != 44 {
		t.Fatalf("an unresolved descriptor with --max-masked 4: %+v", v)
	}
	// A pointer to another segment of the module is not checked either: masked, never skipped silently.
	mod := &x86fixture.Module{Data: tableData(), Refs: []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T"}, {Offset: 44, Segment: "_TEXT"}}}
	v = tableCheck(t, loadTable(tableOffset), tableCode, mod, text, img, tableSyms, 0)
	if v.Same || v.Masked != 4 {
		t.Fatalf("a pointer to the module's code: %+v", v)
	}
}

// bssTable is the exception table of a file's static object: the pointer at 44 is to offset 4 of _BSS, inside the object
// whose public symbol "_obj" starts _BSS. The target holds held there.
func bssTable(t *testing.T, held uint32, syms map[string]uint32) Verdict {
	t.Helper()
	data := tableData()
	copy(data[44:48], le32(4))
	mod := &x86fixture.Module{Data: data, BSS: 8, BSSNames: []x86fixture.BSSName{{Name: "_obj", Offset: 0}},
		Refs: []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T"}, {Offset: 44, Segment: "_BSS"}}}
	img := tableImage()
	copy(img[44:48], le32(held))
	return tableCheck(t, loadTable(tableOffset), tableCode, mod, loadTable(0x402010), img, syms, 0)
}

func TestAPointerToANamedStaticOfTheModuleIsCheckedByItsName(t *testing.T) {
	syms := map[string]uint32{"@$xt$T": 0x404000, "_obj": 0x402100}
	if v := bssTable(t, 0x402104, syms); !v.Same || v.Masked != 0 {
		t.Fatalf("the pointer to _obj+4 where the symbol map places _obj: %+v", v)
	}
	v := bssTable(t, 0x402108, syms)
	if v.Same || !strings.Contains(v.Reason, `into the module's "_obj" should hold 0x00402104, the target holds 0x00402108`) {
		t.Errorf("a pointer to another place: %+v", v)
	}
	// A static whose name the symbol map cannot place says nothing about the address: still masked.
	if v := bssTable(t, 0x402104, tableSyms); v.Same || v.Masked != 4 {
		t.Errorf("an unplaced static: %+v", v)
	}
}

// A masked verdict says what it masked first, so the author knows which name the symbol map lacks.
func TestAMaskedTableEntryIsNamedInTheReason(t *testing.T) {
	text, img := loadTable(0x402010), tableImage()
	v := tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), text, img, nil, 0)
	// The code points at offset 0x10 of _DATA; the walk follows the pointer at 44 back to offset 0, the descriptor's place.
	if !strings.Contains(v.Reason, `the pointer at address 0x00402000 to "@$xt$T", which the symbol map does not hold`) {
		t.Errorf("an unresolved descriptor: %q", v.Reason)
	}
	mod := &x86fixture.Module{Data: tableData(), Refs: []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T"}, {Offset: 44, Segment: "_TEXT"}}}
	v = tableCheck(t, loadTable(tableOffset), tableCode, mod, text, img, tableSyms, 0)
	// The reason names the symbol of that segment the map lacks, so the author knows which name to add.
	if !strings.Contains(v.Reason, `the pointer at address 0x0040202c into the module's segment _TEXT, at "@f$qv", which the symbol map does not hold`) {
		t.Errorf("a pointer to the module's code: %q", v.Reason)
	}
	// A segment with no symbol at all is still only "another segment".
	mod = &x86fixture.Module{Data: tableData(), BSS: 8, Refs: []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T"}, {Offset: 44, Segment: "_BSS"}}}
	if v = tableCheck(t, loadTable(tableOffset), tableCode, mod, text, img, tableSyms, 0); !strings.Contains(v.Reason,
		"the pointer at address 0x0040202c into another segment of the module") {
		t.Errorf("a pointer to a segment with no symbol: %q", v.Reason)
	}
	// A named static the map does not hold says which one.
	mod = &x86fixture.Module{Data: tableData(), BSS: 8, BSSNames: []x86fixture.BSSName{{Name: "_obj", Offset: 0}},
		Refs: []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T"}, {Offset: 44, Segment: "_BSS"}}}
	if v = tableCheck(t, loadTable(tableOffset), tableCode, mod, text, img, tableSyms, 0); !strings.Contains(v.Reason,
		`into the module's segment _BSS, at "_obj", which the symbol map does not hold`) {
		t.Errorf("a pointer to a static the map lacks: %q", v.Reason)
	}
}

// bssCheck runs the gate on `mov eax, [_BSS+4]; ret` for an object whose _BSS holds bss (written by a data record, as
// Borland writes zeros), against a target whose code loads targetAddr and whose .data section at 0x402000 holds raw in
// the file and 16 more bytes the loader zero-fills (0x402010 to 0x402020).
func bssCheck(t *testing.T, bss []byte, targetAddr uint32, raw []byte) Verdict {
	t.Helper()
	text := cat([]byte{0xa1}, le32(targetAddr), []byte{0xc3})
	cfg := workspace(t, text, "int f() { return 0; }")
	if err := os.WriteFile("target.exe", x86fixture.PEWithDataTail(0x400000, text, raw, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	code := cat([]byte{0xa1}, le32(4), []byte{0xc3})
	cfg.Function.Size = len(code)
	mod := &x86fixture.Module{BSS: len(bss), BSSData: bss}
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: code,
		SelfRefs: []x86fixture.SelfRef{{Offset: 1, Segment: "_BSS"}}}}, mod)
	v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return v
}

func TestAZeroStaticInTheZeroFilledTailIsCheckedNotMasked(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 16)
	v := bssCheck(t, make([]byte, 8), 0x402014, raw)
	if !v.Same || v.Masked != 0 || v.DataBytes != 0 || v.ZeroBytes != 4 {
		t.Fatalf("verdict = %+v", v)
	}
	if want := "4 zero-filled bytes checked (segment _BSS at 0x00402010)"; !strings.Contains(v.Reason, want) {
		t.Errorf("reason %q lacks %q", v.Reason, want)
	}
}

func TestAZeroFilledTailIsNotALicence(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 16)
	nonzero := make([]byte, 8)
	nonzero[5] = 1
	if v := bssCheck(t, nonzero, 0x402014, raw); v.Same || !strings.Contains(v.Reason, "zero-fill") {
		t.Errorf("a non-zero object byte against the zero-filled tail: %+v", v)
	}
	if v := bssCheck(t, make([]byte, 8), 0x402004, raw); v.Same || !strings.Contains(v.Reason, "data table") {
		t.Errorf("zero object bytes against non-zero file bytes: %+v", v)
	}
	if v := bssCheck(t, make([]byte, 8), 0x40201e, raw); v.Same || !strings.Contains(v.Reason, "data table") {
		t.Errorf("an extent past the end of the section in memory: %+v", v)
	}
	if v := bssCheck(t, make([]byte, 8), 0x401000, raw); v.Same || !strings.Contains(v.Reason, "data table") {
		t.Errorf("an address in code: %+v", v)
	}
}

func TestAnExtentAcrossTheEndOfTheFileBytesComparesBothParts(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 16)
	raw[14], raw[15] = 0, 0
	// The extent is 0x40200e to 0x402012: two file bytes, then two zero-filled ones.
	v := bssCheck(t, make([]byte, 8), 0x40200e, raw)
	if !v.Same || v.Masked != 0 || v.DataBytes != 2 || v.ZeroBytes != 2 {
		t.Fatalf("zero file bytes then the tail: %+v", v)
	}
	raw[15] = 7
	if v := bssCheck(t, make([]byte, 8), 0x40200e, raw); v.Same {
		t.Errorf("a non-zero file byte before the tail: %+v", v)
	}
}

func TestATableTheGateCannotReadIsDifferentOrSkipped(t *testing.T) {
	text := loadTable(0x402010)
	// The table is in the BSS: the object supplies no bytes, so the reference stays masked as before.
	v := tableCheck(t, loadTable(0), []x86fixture.SelfRef{{Offset: 1, Segment: "_BSS"}}, &x86fixture.Module{BSS: 8},
		loadTable(0x402000), tableImage(), nil, 0)
	if v.Same || v.Masked != 4 || v.DataBytes != 0 {
		t.Errorf("a table in the BSS: %+v", v)
	}
	if want := "the first masked is the fixup at address 0x00401001 into the module's segment _BSS"; !strings.Contains(v.Reason, want) {
		t.Errorf("a table in the BSS is named in the reason: %q", v.Reason)
	}
	// The extent runs past the end of the image's data section.
	v = tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), text, tableImage()[:40], tableSyms, 0)
	if v.Same || !strings.Contains(v.Reason, "data table") {
		t.Errorf("an extent past the image: %+v", v)
	}
	// The address the code loads is in code, not in initialised data.
	v = tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x401000), tableImage(), tableSyms, 0)
	if v.Same || !strings.Contains(v.Reason, "initialised data") {
		t.Errorf("a table address in code: %+v", v)
	}
	// The address is outside every section.
	v = tableCheck(t, loadTable(tableOffset), tableCode, tableModule(), loadTable(0x500000), tableImage(), tableSyms, 0)
	if v.Same || !strings.Contains(v.Reason, "initialised data") {
		t.Errorf("a table address outside the image: %+v", v)
	}
}

func TestAnExtentOverTheCapIsRefused(t *testing.T) {
	big := make([]byte, maxDataTable+44)
	text := loadTable(0x402000)
	data := bytes.Clone(big)
	v := tableCheck(t, loadTable(0), tableCode, &x86fixture.Module{Data: big}, text, data, nil, 0)
	if v.Same || !strings.Contains(v.Reason, fmt.Sprintf("exceeds the cap of %d bytes", maxDataTable)) {
		t.Fatalf("an extent over the cap: %+v", v)
	}
	// The cap itself is allowed.
	v = tableCheck(t, loadTable(0), tableCode, &x86fixture.Module{Data: big[:maxDataTable]}, text, data[:maxDataTable], nil, 0)
	if !v.Same || v.DataBytes != maxDataTable {
		t.Fatalf("an extent of exactly the cap: %+v", v)
	}
}

func TestTwoReferencesMustAgreeOnWhereTheSegmentIs(t *testing.T) {
	code := cat([]byte{0xb8}, le32(tableOffset), []byte{0xb9}, le32(tableOffset), []byte{0xc3})
	refs := []x86fixture.SelfRef{{Offset: 1, Segment: "_DATA"}, {Offset: 6, Segment: "_DATA"}}
	agree := cat([]byte{0xb8}, le32(0x402010), []byte{0xb9}, le32(0x402010), []byte{0xc3})
	v := tableCheck(t, code, refs, tableModule(), agree, tableImage(), tableSyms, 0)
	if !v.Same || v.DataBytes != 48 || v.SelfSegment != 2 {
		t.Fatalf("two references to the same table: %+v", v)
	}
	disagree := cat([]byte{0xb8}, le32(0x402010), []byte{0xb9}, le32(0x402014), []byte{0xc3})
	if v = tableCheck(t, code, refs, tableModule(), disagree, tableImage(), tableSyms, 0); v.Same {
		t.Fatalf("two references that place the segment differently: %+v", v)
	}
}

func TestPointerChainsAreFollowedTwoLevelsDeep(t *testing.T) {
	// Offsets 0x30 -> 0x20 -> 0x10: the code loads 0x30, whose last word points to 0x20, whose last word points to 0x10.
	data := make([]byte, 0x40)
	for i := range data {
		data[i] = byte(i)
	}
	copy(data[0x3c:], le32(0x20))
	copy(data[0x2c:], le32(0x10))
	mod := &x86fixture.Module{Data: data, Refs: []x86fixture.DataRef{{Offset: 0x3c, Segment: "_DATA"}, {Offset: 0x2c, Segment: "_DATA"}}}
	img := bytes.Clone(data)
	copy(img[0x3c:], le32(0x402020))
	copy(img[0x2c:], le32(0x402010))
	text := loadTable(0x402030)
	v := tableCheck(t, loadTable(0x30), tableCode, mod, text, img, nil, 0)
	// Level one is [0x30,0x40), level two is [0x20,0x30); the pointer at 0x2c is checked but its target (level three) is not
	// followed.
	if !v.Same || v.DataBytes != 0x20 {
		t.Fatalf("verdict = %+v", v)
	}
	img[0x14] ^= 1 // inside [0x10,0x1c), which no followed extent covers
	if v = tableCheck(t, loadTable(0x30), tableCode, mod, text, img, nil, 0); !v.Same {
		t.Fatalf("a byte past the depth bound was compared: %+v", v)
	}
}

func TestASegmentPlacedTwoWaysByTheSameBytesIsDifferent(t *testing.T) {
	// The data is all zeros, so both places hold equal bytes; only the base the references imply tells them apart.
	zeros := make([]byte, 64)
	code := cat([]byte{0xb8}, le32(tableOffset), []byte{0xb9}, le32(tableOffset), []byte{0xc3})
	refs := []x86fixture.SelfRef{{Offset: 1, Segment: "_DATA"}, {Offset: 6, Segment: "_DATA"}}
	text := cat([]byte{0xb8}, le32(0x402010), []byte{0xb9}, le32(0x402014), []byte{0xc3})
	v := tableCheck(t, code, refs, &x86fixture.Module{Data: zeros[:32]}, text, zeros, nil, 0)
	if v.Same || !strings.Contains(v.Reason, "earlier reference put it at") {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestARelativeFixupInsideTheTableIsMaskedNotCompared(t *testing.T) {
	mod := &x86fixture.Module{Data: tableData(), Refs: []x86fixture.DataRef{{Offset: 0, Symbol: "@$xt$T", Rel: true}, {Offset: 44, Segment: "_DATA"}}}
	v := tableCheck(t, loadTable(tableOffset), tableCode, mod, loadTable(0x402010), tableImage(), tableSyms, 0)
	if v.Same || v.Masked != 4 {
		t.Fatalf("verdict = %+v", v)
	}
}

// A large zero static is one reference to many bytes, none of which the target holds in its file. The cap bounds what is
// compared with the file; the zero-filled tail is checked byte by byte for zeros whatever its length.
func TestALargeZeroStaticInTheZeroFilledTailIsNotOverTheCap(t *testing.T) {
	check := func(raw []byte, target uint32) Verdict {
		t.Helper()
		text := cat([]byte{0xa1}, le32(target), []byte{0xc3})
		cfg := workspace(t, text, "int f() { return 0; }")
		if err := os.WriteFile("target.exe", x86fixture.PEWithDataTail(0x400000, text, raw, maxDataTable+2048), 0o600); err != nil {
			t.Fatal(err)
		}
		code := cat([]byte{0xa1}, le32(0), []byte{0xc3})
		cfg.Function.Size = len(code)
		mod := &x86fixture.Module{BSS: maxDataTable + 1000, BSSData: make([]byte, maxDataTable+1000)}
		obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: code,
			SelfRefs: []x86fixture.SelfRef{{Offset: 1, Segment: "_BSS"}}}}, mod)
		v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		return v
	}
	v := check(bytes.Repeat([]byte{0x5a}, 16), 0x402010)
	if !v.Same || v.Masked != 0 || v.ZeroBytes != maxDataTable+1000 {
		t.Fatalf("zero bytes in the tail: %+v", v)
	}
	// More than the cap of the same extent is in the file, so the cap applies to it.
	v = check(make([]byte, maxDataTable+44), 0x402000)
	if v.Same || !strings.Contains(v.Reason, fmt.Sprintf("exceeds the cap of %d bytes", maxDataTable)) {
		t.Fatalf("file bytes over the cap and a tail: %+v", v)
	}
}

// A table of a few hundred bytes, such as an array of records, is compared in full.
func TestATableOfRecordsIsComparedToItsLastByte(t *testing.T) {
	module := bytes.Repeat([]byte{0x11}, 720)
	check := func(file []byte) Verdict {
		return tableCheck(t, loadTable(0), tableCode, &x86fixture.Module{Data: module}, loadTable(0x402000), file, nil, 0)
	}
	if v := check(bytes.Clone(module)); !v.Same || v.DataBytes != 720 {
		t.Fatalf("an equal table of 720 bytes: %+v", v)
	}
	other := bytes.Clone(module)
	other[719] = 0x12
	if v := check(other); v.Same || !strings.Contains(v.Reason, "byte 719 of the table") {
		t.Fatalf("the last byte differs: %+v", v)
	}
}
