package seeds

import (
	"strings"
	"testing"
)

func TestFactsOfAGetterThroughThis(t *testing.T) {
	// Visual C++: mov eax,[ecx+0x10]; ret
	f, ok := Read([]byte{0x8b, 0x41, 0x10, 0xc3})
	if !ok || f.Kind != KindGet || f.Offset != 0x10 || f.Width != 4 {
		t.Fatalf("facts = %+v ok=%v", f, ok)
	}
}

func TestFactsOfABorlandByteGetter(t *testing.T) {
	// push ebp; mov ebp,esp; mov eax,[ebp+8]; mov al,[eax+0x0c]; pop ebp; ret
	f, ok := Read([]byte{0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x8a, 0x40, 0x0c, 0x5d, 0xc3})
	if !ok || f.Kind != KindGet || f.Offset != 0x0c || f.Width != 1 {
		t.Fatalf("facts = %+v ok=%v", f, ok)
	}
}

func TestFactsOfASetterAndAStoreAndAConstant(t *testing.T) {
	// mov eax,[esp+4]; mov [ecx+8],eax; ret 4
	if f, ok := Read([]byte{0x8b, 0x44, 0x24, 0x04, 0x89, 0x41, 0x08, 0xc2, 0x04, 0x00}); !ok || f.Kind != KindSet ||
		f.Offset != 8 || f.Width != 4 {
		t.Fatalf("setter: %+v ok=%v", f, ok)
	}
	// mov dword ptr [ecx+0x14],0x5; ret
	if f, ok := Read([]byte{0xc7, 0x41, 0x14, 0x05, 0x00, 0x00, 0x00, 0xc3}); !ok || f.Kind != KindStore ||
		f.Offset != 0x14 || f.Value != 5 || f.Width != 4 {
		t.Fatalf("store: %+v ok=%v", f, ok)
	}
	// mov eax,0x7; ret
	if f, ok := Read([]byte{0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3}); !ok || f.Kind != KindConst || f.Value != 7 {
		t.Fatalf("constant: %+v ok=%v", f, ok)
	}
	// xor eax,eax; ret
	if f, ok := Read([]byte{0x33, 0xc0, 0xc3}); !ok || f.Kind != KindConst || f.Value != 0 {
		t.Fatalf("zero: %+v ok=%v", f, ok)
	}
}

func TestFactsRefuseWhatNoTemplateCovers(t *testing.T) {
	for name, code := range map[string][]byte{
		"a call":          {0xe8, 0, 0, 0, 0, 0xc3},
		"two fields read": {0x8b, 0x41, 0x08, 0x03, 0x41, 0x0c, 0xc3},
		"no ret":          {0x8b, 0x41, 0x08},
		"a branch":        {0x85, 0xc9, 0x74, 0x01, 0x40, 0xc3},
	} {
		if f, ok := Read(code); ok {
			t.Errorf("%s: read %+v", name, f)
		}
	}
}

func TestCandidatesAreOrderedAndRenderPlainSource(t *testing.T) {
	f := Facts{Kind: KindGet, Offset: 8, Width: 4}
	cs := Candidates(f, []string{"-3", "-3 -O1"})
	if len(cs) < 4 {
		t.Fatalf("only %d candidates", len(cs))
	}
	if cs[0].Flags != "-3" || cs[1].Flags != "-3 -O1" || cs[0].Form != cs[1].Form {
		t.Fatalf("the switch sets are not the inner order: %+v %+v", cs[0], cs[1])
	}
	src := cs[0].Render(0x00401000, 4)
	for _, want := range []string{"// 0x00401000 MATCH flags=-3 size=4\n", "struct S", "int f0;", "int f4;", "int f8;",
		"fn_00401000", "return f8;"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	for _, bad := range []string{"pad", "__asm", "0x00401000)"} {
		if strings.Contains(src, bad) {
			t.Errorf("source holds %q:\n%s", bad, src)
		}
	}
}

func TestAByteFieldAtAnOddOffsetGetsCharFillers(t *testing.T) {
	src := Candidates(Facts{Kind: KindGet, Offset: 5, Width: 1}, []string{"/O2"})[0].Render(0x00402000, 4)
	for _, want := range []string{"int f0;", "char f4;", "char f5;", "return f5;"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
}

func TestEveryFormRendersOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range []Facts{{Kind: KindGet, Offset: 4, Width: 2}, {Kind: KindSet, Offset: 4, Width: 4},
		{Kind: KindStore, Offset: 0, Width: 4, Value: 3}, {Kind: KindConst, Value: 1}} {
		for _, c := range Candidates(k, []string{"/O2"}) {
			src := c.Render(0x00403000, 8)
			if seen[src] {
				t.Errorf("a candidate repeats:\n%s", src)
			}
			seen[src] = true
		}
	}
}
