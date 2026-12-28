package x86gate

import (
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestSymbolsFlag(t *testing.T) {
	scratch(t, "void f() { g(); }")
	target := append([]byte(nil), code...)
	copy(target[4:8], []byte{0xf8, 0x0f, 0x00, 0x00}) // a call that reaches 0x00402000
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, append(target, make([]byte, 0x1010)...)), 0o600); err != nil {
		t.Fatal(err)
	}
	f := x86fixture.Func{Name: "@f$qv", Code: code, Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_g", Rel: true}}}
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{f})}
	if err := os.WriteFile("symbols.toml", []byte("[[symbol]]\nname = \"_g\"\naddress = \"0x00402000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ := gateRun(t, s, "--symbols", "symbols.toml")
	if got != 0 || out != "SAME 10 bytes at 0x00401000 (resolved 1, masked 0)\n" {
		t.Fatalf("exit %d, stdout %q", got, out)
	}
	got, out, _ = gateRun(t, s)
	if got != 1 || !strings.Contains(out, "4 masked bytes exceed") {
		t.Fatalf("without the map: exit %d, stdout %q", got, out)
	}
	got, _, errText := gateRun(t, s, "--symbols", "gone.toml")
	if got != 3 || !strings.HasPrefix(errText, "ERROR ") {
		t.Fatalf("missing map: exit %d, stderr %q", got, errText)
	}
}
