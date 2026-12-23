package gate

import (
	"bytes"
	"context"
	"os"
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
	if !strings.Contains(v.Reason, "the pointer at address 0x0040202c into another segment of the module") {
		t.Errorf("a pointer to the module's code: %q", v.Reason)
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
	big := make([]byte, 300)
	text := loadTable(0x402000)
	data := bytes.Clone(big)
	v := tableCheck(t, loadTable(0), tableCode, &x86fixture.Module{Data: big}, text, data, nil, 0)
	if v.Same || !strings.Contains(v.Reason, "exceeds the cap of 256 bytes") {
		t.Fatalf("a 300-byte extent: %+v", v)
	}
	// 256 bytes is allowed.
	v = tableCheck(t, loadTable(0), tableCode, &x86fixture.Module{Data: big[:256]}, text, data[:256], nil, 0)
	if !v.Same || v.DataBytes != 256 {
		t.Fatalf("a 256-byte extent: %+v", v)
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
