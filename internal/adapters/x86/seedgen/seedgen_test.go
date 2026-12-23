package seedgen

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

func TestADeletingDestructorIsTheDtorKind(t *testing.T) {
	// 0x401000: push esi; mov esi,ecx; call 0x401040; test byte [esp+8],1; je +9; push esi; call 0x401050; add esp,4;
	// mov eax,esi; pop esi; ret 4
	code := []byte{0x56, 0x8b, 0xf1, 0xe8, 0x38, 0x00, 0x00, 0x00, 0xf6, 0x44, 0x24, 0x08, 0x01, 0x74, 0x09, 0x56,
		0xe8, 0x3b, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x04, 0x8b, 0xc6, 0x5e, 0xc2, 0x04, 0x00}
	image := append(append([]byte(nil), code...), make([]byte, 0x60-len(code))...)
	img, err := pe.Parse(x86fixture.PE(0x400000, image))
	if err != nil {
		t.Fatal(err)
	}
	kind, cands, ok := For(code, 0x401000, img, []string{"/O2"})
	if !ok || kind != "dtor" || len(cands) != 1 {
		t.Fatalf("For = %q, %d candidates, %v", kind, len(cands), ok)
	}
	if src := cands[0].Render(0x401000, len(code)); !strings.Contains(src, "fn_00401040();\n    if (p0 & 1)\n        fn_00401050(this);") {
		t.Errorf("source:\n%s", src)
	}
}

func TestAStartupFunctionIsTheStartupKindWithItsSymbols(t *testing.T) {
	// 0x401000: push ebp; mov ebp,esp; add esp,-20h; mov eax,0x401050; call 0x401040; mov word [ebp-10h],8;
	// push 0x401058; call 0x401044; pop ecx; mov eax,[ebp-20h]; mov fs:[0],eax; mov esp,ebp; pop ebp; ret
	code := []byte{0x55, 0x8b, 0xec, 0x83, 0xc4, 0xe0, 0xb8, 0x50, 0x10, 0x40, 0x00, 0xe8, 0x30, 0x00, 0x00, 0x00,
		0x66, 0xc7, 0x45, 0xf0, 0x08, 0x00, 0x68, 0x58, 0x10, 0x40, 0x00, 0xe8, 0x24, 0x00, 0x00, 0x00, 0x59, 0x8b, 0x45, 0xe0,
		0x64, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x8b, 0xe5, 0x5d, 0xc3}
	image := append(append([]byte(nil), code...), make([]byte, 0x100-len(code))...)
	copy(image[0x40:], []byte{0x60, 0x10, 0x40, 0x00}) // the table's header at 0x401040: the descriptor at 0x401060
	desc := make([]byte, 0x30)
	desc[0], desc[6] = 1, 0x30
	copy(desc[0x28:], []byte{0x48, 0x10, 0x40, 0x00}) // the destructor at 0x401048
	copy(image[0x60:], append(desc, []byte("Ant\x00")...))
	img, err := pe.Parse(x86fixture.PE(0x400000, image))
	if err != nil {
		t.Fatal(err)
	}
	kind, cands, ok := For(code, 0x401000, img, []string{"-3"})
	if !ok || kind != "startup" || len(cands) != 1 {
		t.Fatalf("For = %q, %d candidates, %v", kind, len(cands), ok)
	}
	if got := cands[0].Symbols["@Ant@$bctr$qv"]; got != 0x401044 {
		t.Errorf("the constructor's symbol = %#x, want 0x401044 (all: %v)", got, cands[0].Symbols)
	}
	if src := cands[0].Render(0x401000, len(code)); !strings.Contains(src, "Ant g_00401058;") {
		t.Errorf("source:\n%s", src)
	}
}

func TestABorlandConstructorThatOnlyCountsIsTheCtorKind(t *testing.T) {
	// push ebp; mov ebp,esp; mov eax,[0x401040]; inc dword [eax]; mov eax,[ebp+8]; pop ebp; ret
	code := []byte{0x55, 0x8b, 0xec, 0xa1, 0x40, 0x10, 0x40, 0x00, 0xff, 0x00, 0x8b, 0x45, 0x08, 0x5d, 0xc3}
	image := append(append([]byte(nil), code...), make([]byte, 0x60-len(code))...)
	img, err := pe.Parse(x86fixture.PE(0x400000, image))
	if err != nil {
		t.Fatal(err)
	}
	kind, cands, ok := For(code, 0x401000, img, []string{"-3"})
	if !ok || kind != "ctor" || len(cands) != 1 {
		t.Fatalf("For = %q, %d candidates, %v", kind, len(cands), ok)
	}
	if src := cands[0].Render(0x401000, len(code)); !strings.Contains(src, "++*g_00401040;\n    return p;") {
		t.Errorf("source:\n%s", src)
	}
}

func TestABorlandDestructorIsTheDtorKindToo(t *testing.T) {
	// 0x401000: push ebp; mov ebp,esp; cmp [ebp+8],0; je done; mov eax,[0x401040]; dec [eax]; push 0; push [ebp+8];
	// call 0x401050; add esp,8; test byte [ebp+0ch],1; je done; push [ebp+8]; call 0x401058; pop ecx; done: pop ebp; ret
	code := []byte{0x55, 0x8b, 0xec, 0x83, 0x7d, 0x08, 0x00, 0x74, 0x23, 0xa1, 0x40, 0x10, 0x40, 0x00, 0xff, 0x08,
		0x6a, 0x00, 0xff, 0x75, 0x08, 0xe8, 0x36, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x08, 0xf6, 0x45, 0x0c, 0x01, 0x74, 0x09,
		0xff, 0x75, 0x08, 0xe8, 0x2d, 0x00, 0x00, 0x00, 0x59, 0x5d, 0xc3}
	image := append(append([]byte(nil), code...), make([]byte, 0x60-len(code))...)
	img, err := pe.Parse(x86fixture.PE(0x400000, image))
	if err != nil {
		t.Fatal(err)
	}
	kind, cands, ok := For(code, 0x401000, img, []string{"-3 -r-"})
	if !ok || kind != "dtor" || len(cands) != 1 {
		t.Fatalf("For = %q, %d candidates, %v", kind, len(cands), ok)
	}
	if src := cands[0].Render(0x401000, len(code)); !strings.Contains(src, "--*g_00401040;\n        fn_00401050(p, 0);") {
		t.Errorf("source:\n%s", src)
	}
}
