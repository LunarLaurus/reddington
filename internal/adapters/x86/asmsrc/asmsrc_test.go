package asmsrc

import (
	"errors"
	"strings"
	"testing"
)

func TestSourceNamesCallsJumpsAndData(t *testing.T) {
	code := []byte{
		0xE8, 0xFB, 0x00, 0x00, 0x00, // call 0x1100
		0x72, 0x05, // jb 0x100c
		0xA1, 0x00, 0x20, 0x00, 0x00, // mov eax,[0x2000]
		0x8B, 0x5D, 0xEC, // mov ebx,[ebp-14h]
		0xC3,
		0x90, 0x90,
	}
	got, err := Source(0x1000, code, func(a uint32) bool { return a >= 0x1000 && a < 0x3000 })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"extrn\t_fn_00001100:near", "extrn\t_g_00002000:dword", "jb\tshort L_0000100c",
		"L_0000100c:\n\tmov\tebx, dword ptr [ebp-14h]", "mov\teax, dword ptr _g_00002000", "public\t_fn_00001000", "\tret\n_fn"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestClassify(t *testing.T) {
	h := NewHabits()
	h.Learn(0, []byte{0x8B, 0xC3, 0x33, 0xC0, 0xC3}) // the compiler writes 8b and 33
	if got := h.Classify(0, []byte{0x8B, 0xC3, 0x33, 0xC0, 0xC3}); len(got) != 0 {
		t.Errorf("compiled code flagged: %v", got)
	}
	got := strings.Join(h.Classify(0, []byte{0x31, 0xC0, 0xE8, 0, 0, 0, 0, 0x72, 0x00, 0xF9, 0xC3}), "; ")
	for _, want := range []string{"encoding 31", "flags a call returned", "uses stc"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestExtendedLoadsStateTheirSize(t *testing.T) {
	got, err := Source(0x1000, []byte{0xDB, 0x2D, 0x00, 0x20, 0x00, 0x00, 0xC3}, func(a uint32) bool { return a == 0x2000 })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "fld\ttbyte ptr _g_00002000") {
		t.Errorf("no size on the load:\n%s", got)
	}
}

func TestExchangeKeepsItsRegisterField(t *testing.T) {
	got, err := Source(0, []byte{0x87, 0xF7, 0xC3}, func(uint32) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "xchg\tesi, edi") {
		t.Errorf("operands in the other order:\n%s", got)
	}
}

func TestAShortAbsoluteAddressIsRefused(t *testing.T) {
	// mov edx, fs:[4] with a 16-bit address.
	if _, err := Source(0, []byte{0x64, 0x67, 0x8B, 0x16, 0x04, 0x00, 0xC3}, func(uint32) bool { return false }); err == nil {
		t.Error("written although the assembler cannot say it")
	}
}

func TestNeighboursShareAModule(t *testing.T) {
	// The first function jumps short into the second, which calls the first.
	code := []byte{0xEB, 0x00, 0xE8, 0xF9, 0xFF, 0xFF, 0xFF, 0xC3}
	no := func(uint32) bool { return false }
	var out *Outside
	if _, err := Source(0x10, code[:2], no); !errors.As(err, &out) || out.To != 0x12 {
		t.Fatalf("alone: %v", err)
	}
	got, err := Source(0x10, code, no, 0x12)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "_fn_00000010\tendp\n\tpublic\t_fn_00000012") || strings.Contains(got, "extrn") {
		t.Errorf("not one module:\n%s", got)
	}
}

func TestAWaitBelongsToTheControlInstructionAfterIt(t *testing.T) {
	got, err := Source(0, []byte{0x9B, 0xD9, 0x3C, 0x24, 0x9B, 0xD9, 0x2C, 0x24, 0xC3}, func(uint32) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "wait") || !strings.Contains(got, "fstcw\tword ptr [esp]\n\tfldcw\tword ptr [esp]") {
		t.Errorf("waits written twice:\n%s", got)
	}
}

func TestAJumpTableIsWrittenAsLabels(t *testing.T) {
	code := []byte{0x2E, 0xFF, 0x24, 0x85, 0x08, 0x10, 0x00, 0x00, // jmp cs:[eax*4+0x1008]
		0x0C, 0x10, 0x00, 0x00, // the table: one entry
		0xC3}
	got, err := Source(0x1000, code, func(a uint32) bool { return a >= 0x1000 && a < 0x2000 })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "dword ptr cs:L_00001008[eax*4]") || !strings.Contains(got, "L_00001008:\n\tdd\toffset L_0000100c") {
		t.Errorf("table not written:\n%s", got)
	}
}

func TestARegisterAsBothBaseAndIndexIsScaledOnce(t *testing.T) {
	got, err := Source(0, []byte{0x8D, 0x0C, 0x49, 0xC3}, func(uint32) bool { return false }) // lea ecx,[ecx+ecx*2]
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "[ecx+ecx*2]") {
		t.Errorf("scaled twice:\n%s", got)
	}
}

func TestALoneControlWordLoadIsRefused(t *testing.T) {
	if _, err := Source(0, []byte{0xD9, 0x2C, 0x24, 0xC3}, func(uint32) bool { return false }); err == nil {
		t.Error("written although the assembler would add a wait")
	}
}

// An import library's stub is one jump through a pointer; a jump through a register is not one.
func TestAStubThroughAPointerIsNotTheCompilers(t *testing.T) {
	if got := NewHabits().Classify(0x401000, []byte{0xff, 0x25, 0x40, 0x20, 0x40, 0x00}); len(got) != 1 || got[0] != Stub {
		t.Errorf("jmp [slot]: %v", got)
	}
	if got := NewHabits().Classify(0x401000, []byte{0xff, 0xe0}); len(got) != 0 {
		t.Errorf("jmp eax: %v", got)
	}
}
