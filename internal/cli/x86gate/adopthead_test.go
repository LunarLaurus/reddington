package x86gate

import (
	"strings"
	"testing"
)

func TestBoolIsDefinedOnlyWhereSaid(t *testing.T) {
	if got := boolFor("int f(int boolean) { return 0; }"); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := boolFor("bool f() { return true; }"); !strings.Contains(got, "#define bool unsigned char") {
		t.Fatalf("got %q", got)
	}
}

func TestAClassOfMFCIncludesItsHeaders(t *testing.T) {
	if !usesMFC(map[uint32]string{0x402000: "MFC42.DLL!#12"}) || usesMFC(map[uint32]string{0x402000: "user32.dll!Beep"}) {
		t.Fatal("the libraries of MFC")
	}
	if got := systemHeaders("void f(CWnd *w) { }", nil, true); !strings.Contains(got, "#include <afxwin.h>") {
		t.Fatalf("got %q", got)
	}
	if got := systemHeaders("void f(CThing *w) { }", nil, true); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestSystemHeadersFollowTypesAndImports(t *testing.T) {
	imports := importedNames(map[uint32]string{0x402000: "user32.dll!InvalidateRect", 0x402004: "kernel32.dll!Sleep"})
	for text, want := range map[string]string{
		"int f(int a) { return g(a); }":         "",
		"void f(HWND w) { }":                    "#include <windows.h>\n",
		"void f(void) { Sleep(1); }":            "#include <windows.h>\n",
		"MMRESULT f(void) { return 0; }":        "#include <windows.h>\n#include <mmsystem.h>\n",
		"#include <windows.h>\nvoid f(HWND w);": "",
		"void f(void) { InvalidateRects(0); }":  "",
	} {
		if got := systemHeaders(text, imports, false); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}
