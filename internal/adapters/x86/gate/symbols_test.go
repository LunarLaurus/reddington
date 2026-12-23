package gate

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// callTarget is a target whose call at offset 4 reaches 0x00402000 from a function at 0x00401000.
func callTarget() []byte {
	t := append([]byte(nil), body...)
	copy(t[4:8], []byte{0xf8, 0x0f, 0x00, 0x00}) // 0x402000 - (0x401004 + 4)
	return t
}

func callObject(format string) []byte {
	f := x86fixture.Func{Name: "@f$qv", Code: body, Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_printf", Rel: true}}}
	if format == "coff" {
		f.Name = "?f@@YAXXZ"
		return x86fixture.COFF([]x86fixture.Func{f})
	}
	return x86fixture.OMF([]x86fixture.Func{f})
}

func TestSymbolMapResolvesCalls(t *testing.T) {
	for _, format := range []string{"omf", "coff"} {
		cfg := workspace(t, callTarget(), "void f() { printf(); }")
		cfg.ObjFormat = format
		if format == "coff" {
			cfg.Function.Flags = "/O2"
		}
		stub := &stubRunner{object: callObject(format)}

		cfg.Symbols = map[string]uint32{"_printf": 0x402000}
		v, err := Check(context.Background(), cfg, stub)
		if err != nil || !v.Same || v.Resolved != 1 || v.Masked != 0 ||
			v.Reason != "10 bytes at 0x00401000 (resolved 1, masked 0)" {
			t.Fatalf("%s mapped correctly: verdict = %+v, err = %v", format, v, err)
		}

		cfg.Symbols = map[string]uint32{"_printf": 0x402010} // the wrong function
		v, err = Check(context.Background(), cfg, stub)
		want := `fixup at 0x00401004 to "_printf": expected address 0x00402010, the target calls address 0x00402000`
		if err != nil || v.Same || !strings.Contains(v.Reason, want) {
			t.Fatalf("%s mapped wrongly: verdict = %+v, err = %v", format, v, err)
		}

		cfg.Symbols = map[string]uint32{"_other": 0x402000} // symbol not in the map: masked and limited
		v, err = Check(context.Background(), cfg, stub)
		if err != nil || v.Same || v.Masked != 4 || v.Resolved != 0 ||
			!strings.Contains(v.Reason, "4 masked bytes exceed the limit of 0") {
			t.Fatalf("%s unmapped: verdict = %+v, err = %v", format, v, err)
		}
		cfg.MaxMasked = 4
		v, err = Check(context.Background(), cfg, stub)
		if err != nil || !v.Same || v.Masked != 4 || v.Resolved != 0 {
			t.Fatalf("%s unmapped within limit: verdict = %+v, err = %v", format, v, err)
		}
	}
}

func TestSymbolMapResolvesAbsoluteReferenceWithAddend(t *testing.T) {
	// mov eax, [g+4]: the object holds the addend 4, the linker writes g+4.
	code := []byte{0xa1, 4, 0, 0, 0, 0xc3}
	target := []byte{0xa1, 0x04, 0x30, 0x40, 0x00, 0xc3} // g = 0x00403000
	cfg := workspace(t, target, "int f() { return g[1]; }")
	cfg.Function.Size = len(code)
	cfg.Symbols = map[string]uint32{"_g": 0x403000}
	obj := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code, Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_g"}}}})
	v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil || !v.Same || v.Resolved != 1 {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
}

func TestSymbolMapFile(t *testing.T) {
	m, err := ParseSymbols([]byte("[[symbol]]\nname = \"_printf\"\naddress = \"0x004043ac\"\n"))
	if err != nil || m["_printf"] != 0x4043ac {
		t.Fatalf("map = %v, err = %v", m, err)
	}
	for name, text := range map[string]string{
		"no name":     "[[symbol]]\naddress = \"0x1\"\n",
		"bad address": "[[symbol]]\nname = \"a\"\naddress = \"zz\"\n",
		"duplicate":   "[[symbol]]\nname = \"a\"\naddress = \"0x1\"\n[[symbol]]\nname = \"a\"\naddress = \"0x2\"\n",
		"unknown key": "[[symbol]]\nname = \"a\"\naddress = \"0x1\"\nbytes = \"00\"\n",
	} {
		if _, err := ParseSymbols([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSymbolMapAddressesMustBeExplicitHex(t *testing.T) {
	for name, addr := range map[string]string{
		"decimal": "4194304", "octal": "010", "binary": "0b101", "octal prefix": "0o17", "zero": "0x0",
		"too long": "0x100000000", "sign": "+0x401000", "spaces": " 0x401000", "underscore": "0x40_1000", "empty": "",
	} {
		text := "[[symbol]]\nname = \"a\"\naddress = \"" + addr + "\"\n"
		if _, err := ParseSymbols([]byte(text)); err == nil {
			t.Errorf("%s: %q accepted", name, addr)
		}
	}
	if m, err := ParseSymbols([]byte("[[symbol]]\nname = \"a\"\naddress = \"0x0049B608\"\n")); err != nil || m["a"] != 0x49b608 {
		t.Fatalf("map = %v, err = %v", m, err)
	}
}

func TestSymbolMapAddressesMustLieInTheTargetImage(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	if err := ValidateSymbolsInImage(cfg.Target, map[string]uint32{"a": 0x401000, "b": 0x401009}); err != nil {
		t.Fatalf("addresses inside the image refused: %v", err)
	}
	for _, addr := range []uint32{0x402000, 0x400000, 0x1} {
		err := ValidateSymbolsInImage(cfg.Target, map[string]uint32{"evil": addr})
		if err == nil || !strings.Contains(err.Error(), "evil") {
			t.Errorf("address %#x outside the image: err = %v", addr, err)
		}
	}
	if err := ValidateSymbolsInImage(cfg.Target, nil); err != nil {
		t.Fatalf("an empty map: %v", err)
	}
	if err := ValidateSymbolsInImage("missing.exe", map[string]uint32{"a": 0x401000}); err == nil {
		t.Fatal("a missing target was accepted")
	}
}

func TestAnExplicitSymbolWinsOverTheAddressInAName(t *testing.T) {
	r := symbolResolver{explicit: map[string]uint32{"@fn_00401000$qv": 0x402000}, fromNames: true}
	if got, ok := r.resolve("@fn_00401000$qv"); !ok || got != 0x402000 {
		t.Fatalf("resolve = %#x, %v; the map must win over the name", got, ok)
	}
	if got, ok := r.resolve("@fn_00401234$qv"); !ok || got != 0x401234 {
		t.Fatalf("resolve = %#x, %v; a name outside the map keeps its own address", got, ok)
	}
}

// A family's absolute symbols resolve without the symbol map and without --symbols-from-names: they are facts of the
// run-time library, not a naming rule.
func TestAFamilysAbsoluteSymbolResolvesWithoutTheMap(t *testing.T) {
	r := symbolResolver{absolute: func(n string) (uint32, bool) { return 0, n == "__except_list" }}
	if a, ok := r.resolve("__except_list"); !ok || a != 0 {
		t.Errorf("resolve(__except_list) = %#x, %v", a, ok)
	}
	if _, ok := r.resolve("_printf"); ok {
		t.Error("an unknown name resolved")
	}
	c := Config{Compiler: "msvc-5.0-sp3", ObjFormat: "coff"}
	if a, ok := c.resolver().resolve("__except_list"); !ok || a != 0 {
		t.Errorf("the MSVC profile's resolver: __except_list = %#x, %v", a, ok)
	}
}
