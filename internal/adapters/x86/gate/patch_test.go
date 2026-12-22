package gate

import (
	"bytes"
	"context"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestCompileAndSelect(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	obj, err := Compile(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Select(obj, cfg.Function)
	if err != nil || !bytes.Equal(f.Bytes, body) {
		t.Fatalf("selected %+v, err = %v", f, err)
	}
	cfg.Function.Symbol = "nothing"
	if _, err := Select(obj, cfg.Function); err == nil {
		t.Fatal("a missing symbol was selected")
	}
}

func TestPatchWritesTheValueTheLinkerWould(t *testing.T) {
	cfg := workspace(t, callTarget(), "void f() { printf(); }")
	obj, err := Compile(context.Background(), cfg, &stubRunner{object: callObject("omf")})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Select(obj, cfg.Function)
	if err != nil {
		t.Fatal(err)
	}

	cfg.Symbols = map[string]uint32{"_printf": 0x402000}
	got, unresolved := Patch(f, cfg.Function.Address, cfg)
	if len(unresolved) != 0 || !bytes.Equal(got, callTarget()) {
		t.Fatalf("patched = %x, unresolved = %+v", got, unresolved)
	}
	if !bytes.Equal(f.Bytes, body) {
		t.Fatal("Patch changed the function it was given")
	}

	cfg.Symbols = nil
	got, unresolved = Patch(f, cfg.Function.Address, cfg)
	if len(unresolved) != 1 || unresolved[0].Offset != 4 || unresolved[0].Symbol != "_printf" || !bytes.Equal(got, body) {
		t.Fatalf("no map: patched = %x, unresolved = %+v", got, unresolved)
	}
}

func TestPatchAbsoluteReferenceAddsTheAddend(t *testing.T) {
	code := []byte{0xa1, 4, 0, 0, 0, 0xc3}
	cfg := workspace(t, []byte{0xa1, 0x04, 0x30, 0x40, 0x00, 0xc3}, "int f() { return g[1]; }")
	cfg.Function.Size = len(code)
	obj, err := Compile(context.Background(), cfg, &stubRunner{object: x86fixture.OMF([]x86fixture.Func{
		{Name: "@f$qv", Code: code, Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_g"}}}})})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := Select(obj, cfg.Function)
	cfg.Symbols = map[string]uint32{"_g": 0x403000}
	got, unresolved := Patch(f, cfg.Function.Address, cfg)
	if len(unresolved) != 0 || !bytes.Equal(got, []byte{0xa1, 0x04, 0x30, 0x40, 0x00, 0xc3}) {
		t.Fatalf("patched = %x, unresolved = %+v", got, unresolved)
	}
}

func TestPatchResolvesNameEncodedSymbols(t *testing.T) {
	cfg := workspace(t, callTarget(), "void f() { fn_00402000(); }")
	cfg.SymbolsFromNames = true
	obj, err := Compile(context.Background(), cfg, &stubRunner{object: callTo("@fn_00402000$qv")})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := Select(obj, cfg.Function)
	got, unresolved := Patch(f, cfg.Function.Address, cfg)
	if len(unresolved) != 0 || !bytes.Equal(got, callTarget()) {
		t.Fatalf("patched = %x, unresolved = %+v", got, unresolved)
	}
}
