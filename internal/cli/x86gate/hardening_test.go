package x86gate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func sumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func goodStub() *stub {
	return &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
}

func TestPinnedFunctionList(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	pin := sumHex([]byte(list))
	if got, out, _ := gateRun(t, goodStub(), "--functions-sha256", pin); got != 0 {
		t.Fatalf("matching pin: exit %d, stdout %q", got, out)
	}
	// A patch replaces the list in the scratch tree (here: a different size), so the pin no longer matches.
	patched := strings.Replace(list, "size = 10", "size = 9", 1)
	if err := os.WriteFile(".reddington/functions.toml", []byte(patched), 0o600); err != nil {
		t.Fatal(err)
	}
	s := goodStub()
	got, _, errText := gateRun(t, s, "--functions-sha256", pin)
	if got != 3 || !strings.Contains(errText, "pinned SHA-256") || s.args != nil {
		t.Fatalf("replaced list: exit %d, stderr %q, compiler ran: %v", got, errText, s.args != nil)
	}
}

func TestPinnedSymbolMap(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	text := "[[symbol]]\nname = \"_g\"\naddress = \"0x00401004\"\n"
	if err := os.WriteFile("symbols.toml", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := gateRun(t, goodStub(), "--symbols", "symbols.toml", "--symbols-sha256", sumHex([]byte(text))); got != 0 {
		t.Fatalf("matching pin: exit %d", got)
	}
	if got, _, errText := gateRun(t, goodStub(), "--symbols", "symbols.toml", "--symbols-sha256", sumHex([]byte("x"))); got != 3 ||
		!strings.Contains(errText, "pinned SHA-256") {
		t.Fatalf("wrong pin: exit %d, stderr %q", got, errText)
	}
	if got, _, _ := gateRun(t, goodStub(), "--symbols-sha256", sumHex([]byte(text))); got != 3 {
		t.Fatalf("pin without a map: exit %d", got)
	}
}

func TestStrictPaths(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	if got, _, errText := gateRun(t, goodStub(), "--strict-paths"); got != 3 || !strings.Contains(errText, "inside the scratch tree") {
		t.Fatalf("default list inside the tree: exit %d, stderr %q", got, errText)
	}
	outside := filepath.Join(t.TempDir(), "functions.toml")
	if err := os.WriteFile(outside, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, out, errText := gateRun(t, goodStub(), "--strict-paths", "--functions", outside); got != 0 {
		t.Fatalf("list outside the tree: exit %d, stdout %q, stderr %q", got, out, errText)
	}
	if got, _, _ := gateRun(t, goodStub(), "--strict-paths", "--functions", outside, "--symbols", "symbols.toml"); got != 3 {
		t.Fatalf("symbol map inside the tree: exit %d", got)
	}
}

func TestForbiddenHeaderAndSwitchesThroughTheCommand(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	if err := os.WriteFile("src/extra.h", []byte("#pragma option -B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := goodStub()
	if got, out, _ := gateRun(t, s); got != 2 || !strings.Contains(out, "src/extra.h") || s.args != nil {
		t.Fatalf("header: exit %d, stdout %q, compiler ran: %v", got, out, s.args != nil)
	}
	if err := os.Remove("src/extra.h"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".reddington/flags", []byte("-3 -Eevil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s = goodStub()
	if got, _, errText := gateRun(t, s); got != 3 || !strings.Contains(errText, "allowed list") || s.args != nil {
		t.Fatalf("switch -E: exit %d, stderr %q", got, errText)
	}
}

func TestSymbolsFromNamesFlag(t *testing.T) {
	scratch(t, "void f() { fn_00402000(); }")
	target := append([]byte(nil), code...)
	copy(target[4:8], []byte{0xf8, 0x0f, 0x00, 0x00}) // a call that reaches 0x00402000
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, target), 0o600); err != nil {
		t.Fatal(err)
	}
	mk := func(name string) *stub {
		f := x86fixture.Func{Name: "@f$qv", Code: code, Refs: []x86fixture.Ref{{Offset: 4, Symbol: name, Rel: true}}}
		return &stub{object: x86fixture.OMF([]x86fixture.Func{f})}
	}
	got, out, _ := gateRun(t, mk("@fn_00402000$qv"), "--symbols-from-names")
	if got != 0 || out != "SAME 10 bytes at 0x00401000 (resolved 1, masked 0)\n" {
		t.Fatalf("right name: exit %d, stdout %q", got, out)
	}
	got, out, _ = gateRun(t, mk("@fn_00402010$qv"), "--symbols-from-names")
	if got != 1 || !strings.Contains(out, "expected address 0x00402010, the target calls address 0x00402000") {
		t.Fatalf("wrong name: exit %d, stdout %q", got, out)
	}
	got, out, _ = gateRun(t, mk("@fn_0040200$qv"), "--symbols-from-names")
	if got != 1 || !strings.Contains(out, "4 masked bytes exceed") {
		t.Fatalf("malformed name: exit %d, stdout %q", got, out)
	}
	got, out, _ = gateRun(t, mk("@fn_00402000$qv"))
	if got != 1 || !strings.Contains(out, "4 masked bytes exceed") {
		t.Fatalf("flag off: exit %d, stdout %q", got, out)
	}
}
