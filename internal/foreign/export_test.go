package foreign

import (
	"strings"
	"testing"
)

func TestAnExportNeedsNoHeader(t *testing.T) {
	var files []*File
	for _, src := range []string{
		"undefined4 __cdecl FUN_00401000(int param_1)\n{\n  iRam00402000 = func_0x00401020(param_1);\n  FUN_00401040();\n  return FUN_00401020(DAT_00402004);\n}\n",
		"int __cdecl FUN_00401020(uint param_1)\n{\n  return param_1;\n}\n",
	} {
		f, err := NewFile(src)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	h := NewHeader("")
	for _, f := range files {
		h.Declare(f)
	}
	own := func(name string) uint32 {
		a, ok := OwnAddress(name)
		if !ok {
			t.Errorf("no address in %s", name)
		}
		return a
	}
	out, err := h.Source(files[0], Names{Function: own, Global: own})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"fn_00401000", "fn_00401020(unsigned int)", "int fn_00401040(...)", "g_00402000", "g_00402004"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "FUN_") || strings.Contains(text, "func_0x") || strings.Contains(text, "iRam") {
		t.Errorf("a decompiler's name is left in\n%s", text)
	}
}

func TestAValueWithoutASourceIsDraftedOnlyWhenAskedAndSaidSo(t *testing.T) {
	f, err := NewFile("int __cdecl FUN_00401000(void)\n{\n  int a;\n  a = in_EAX;\n  return a;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	name := func(string) uint32 { return 0x401000 }
	h := NewHeader("")
	if _, err := h.Source(f, Names{name, name}); err == nil || f.Approximated {
		t.Fatalf("not refused: %v, approximated %v", err, f.Approximated)
	}
	h.Unknown = true
	out, err := h.Source(f, Names{name, name})
	if err != nil || !f.Approximated || !strings.Contains(out.String(), "int in_EAX;") {
		t.Fatalf("%v, approximated %v", err, f.Approximated)
	}
}

func TestAddressesOfNamesAndFiles(t *testing.T) {
	for name, want := range map[string]uint32{"FUN_00401000": 0x401000, "g_00402000": 0x402000, "puRam00402004": 0x402004} {
		if got, ok := OwnAddress(name); !ok || got != want {
			t.Errorf("%s: 0x%x %v", name, got, ok)
		}
	}
	if _, ok := OwnAddress("node_new"); ok {
		t.Error("a plain name gave an address")
	}
	if got, ok := FileAddress("00401000"); !ok || got != 0x401000 {
		t.Errorf("file: 0x%x %v", got, ok)
	}
	if _, ok := FileAddress("main"); ok {
		t.Error("a plain file name gave an address")
	}
}
