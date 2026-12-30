package foreign

import (
	"strings"
	"testing"
)

func TestBorlandNamesTheSystemTypesAsItsHeadersDo(t *testing.T) {
	got := drafted(t, "borland", "void __cdecl f(void)\n{\n  tagMSG local_1c;\n  Short sVar1;\n  sVar1 = (Short)local_1c.message;\n}\n")
	if strings.Contains(got, "tagMSG") || strings.Contains(got, "Short") || !strings.Contains(got, "MSG local_1c") {
		t.Errorf("borland: %s", got)
	}
	if other := drafted(t, "msvc", "void __cdecl f(void)\n{\n  tagMSG local_1c;\n}\n"); !strings.Contains(other, "tagMSG") {
		t.Errorf("another family: %s", other)
	}
}

func TestBorlandTakesNoKeywordForAType(t *testing.T) {
	got := drafted(t, "borland", "int __cdecl f(int *a)\n{\n  return *a;\n}\n")
	if strings.Contains(got, "typedef char return") {
		t.Errorf("got %s", got)
	}
}

func TestBorlandDeclaresACalleeIntWhereItsResultIsTaken(t *testing.T) {
	const header = "void __cdecl take(int);\n"
	for family, want := range map[string]string{"borland": "int __cdecl fn_", "msvc": "void __cdecl fn_"} {
		f, err := NewFile("int __cdecl f(int a)\n{\n  a = take(a);\n  return a;\n}\n")
		if err != nil {
			t.Fatal(err)
		}
		h := NewHeader(header)
		h.Family = family
		address := func(n string) uint32 {
			if n == "take" {
				return 0x402000
			}
			return 0x401000
		}
		s, err := h.Source(f, Names{address, address})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(strings.Fields(s.String()), " "); !strings.Contains(got, want+"00402000(int)") {
			t.Errorf("%s: %s", family, got)
		}
	}
}
