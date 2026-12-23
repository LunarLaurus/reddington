package pe

import (
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// program is a synthetic program whose code is two jumps through the import table, the entry at offset 0.
func program(t *testing.T) ([]byte, []uint32) {
	t.Helper()
	var got []uint32
	data := x86fixture.PEProgram(0x400000, 16, 0, "KERNEL32.dll", []string{"ExitProcess", "GetVersion"},
		func(slots []uint32) []byte {
			got = slots
			code := make([]byte, 16)
			for i, s := range slots {
				code[6*i], code[6*i+1] = 0xFF, 0x25
				code[6*i+2], code[6*i+3], code[6*i+4], code[6*i+5] = byte(s), byte(s>>8), byte(s>>16), byte(s>>24)
			}
			return code
		})
	return data, got
}

func TestTheEntryPointAndTheCodeSectionAreRead(t *testing.T) {
	data, _ := program(t)
	img, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if img.Entry != 0x401000 || img.SectionAlignment != 0x1000 {
		t.Fatalf("entry %#x, alignment %#x; want 0x401000 and 0x1000", img.Entry, img.SectionAlignment)
	}
	code, err := img.CodeSection()
	if err != nil || code.Name != ".text" || code.VA != 0x401000 {
		t.Fatalf("code section %+v, %v", code, err)
	}
	if start, end := img.CodeRange(); start != 0x401000 || end != 0x402000 {
		t.Fatalf("code range %#x to %#x; want 0x401000 to 0x402000, rounded up to the section alignment", start, end)
	}
}

func TestImportsAreReadSlotBySlot(t *testing.T) {
	data, slots := program(t)
	img, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	imports, err := img.Imports()
	if err != nil {
		t.Fatal(err)
	}
	if len(imports) != 2 || imports[slots[0]] != "KERNEL32.dll!ExitProcess" || imports[slots[1]] != "KERNEL32.dll!GetVersion" {
		t.Fatalf("imports = %v, slots %#x", imports, slots)
	}
}

func TestAnImageWithNoImportTableHasNoImports(t *testing.T) {
	img, err := Parse(x86fixture.PE(0x400000, []byte{0xC3}))
	if err != nil {
		t.Fatal(err)
	}
	imports, err := img.Imports()
	if err != nil || len(imports) != 0 {
		t.Fatalf("imports = %v, %v", imports, err)
	}
	if _, err := img.CodeSection(); err != nil {
		t.Fatalf("an image with no entry point falls back to its first code section: %v", err)
	}
}

// Every damaged import table is an error or a partial answer, never a panic or a hang.
func TestADamagedImportTableNeverPanics(t *testing.T) {
	data, _ := program(t)
	for cut := 0x400; cut < len(data); cut += 3 {
		img, err := Parse(data[:cut])
		if err != nil {
			continue
		}
		_, _ = img.Imports()
	}
	for i := 0x400 + 0x1000; i < len(data); i++ { // flip every byte of .idata in turn
		bad := append([]byte(nil), data...)
		bad[i] ^= 0xFF
		img, err := Parse(bad)
		if err != nil {
			continue
		}
		_, _ = img.Imports()
	}
}
