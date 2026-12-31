package pe

import (
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestExportsAreReadByNameAndAddress(t *testing.T) {
	text := make([]byte, 0x20)
	data := x86fixture.PEWithExports(0x400000, text, make([]byte, 8), []x86fixture.ExportEntry{
		{Name: "?GetX@Foo@@QBEHXZ", VA: 0x401010},
		{Name: "??0Foo@@QAE@XZ", VA: 0x401000},
	})
	img, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := img.ExportEntries()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d exports, want 2: %+v", len(got), got)
	}
	if got[0].Name != "??0Foo@@QAE@XZ" || got[0].VA != 0x401000 || got[0].Ordinal != 2 {
		t.Errorf("first export %+v: want the constructor at 0x401000 with ordinal 2 (sorted by name)", got[0])
	}
	if got[1].Name != "?GetX@Foo@@QBEHXZ" || got[1].VA != 0x401010 || got[1].Ordinal != 1 {
		t.Errorf("second export %+v", got[1])
	}
}

func TestAForwardedExportHasAForwarderAndNoAddress(t *testing.T) {
	data := x86fixture.PEWithExports(0x400000, make([]byte, 0x20), nil, []x86fixture.ExportEntry{
		{Name: "?Here@@YAXXZ", VA: 0x401000},
		{Name: "?There@@YAXXZ", Forward: "OTHER.?There@@YAXXZ"},
	})
	img, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := img.ExportEntries()
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	if got[0].Name != "?Here@@YAXXZ" || got[0].VA != 0x401000 || got[0].Forwarder != "" {
		t.Errorf("local export %+v", got[0])
	}
	if got[1].Name != "?There@@YAXXZ" || got[1].VA != 0 || got[1].Forwarder != "OTHER.?There@@YAXXZ" {
		t.Errorf("forwarded export %+v", got[1])
	}
}

func TestAnImageWithoutExportsHasNone(t *testing.T) {
	img, err := Parse(x86fixture.PE(0x400000, []byte{0xC3}))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := img.ExportEntries(); err != nil || len(got) != 0 {
		t.Fatalf("exports %+v, %v; want none", got, err)
	}
}

func TestADamagedExportTableIsAnErrorNotAPanic(t *testing.T) {
	exports := []x86fixture.ExportEntry{{Name: "a", VA: 0x401000}}
	data := x86fixture.PEWithExports(0x400000, make([]byte, 0x20), nil, exports)
	img, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	img.ExportRVA += 0x10000 // points outside every section
	if _, err := img.ExportEntries(); err == nil {
		t.Fatal("an export directory outside the image was accepted")
	}
}
