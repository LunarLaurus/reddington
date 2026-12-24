package gate

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// openCode is an open function of seven bytes that ends in ret.
var openCode = []byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3}

// openWorkspace is a workspace for an open function: a target holding code followed by tail, an entry with a gap of 16 and no
// size, and a source whose header declares size=declared (0 means no size= at all).
func openWorkspace(t *testing.T, code, tail []byte, declared int) Config {
	t.Helper()
	header := "// 0x00401000 OPEN flags=-3"
	if declared > 0 {
		header += " size=" + strconv.Itoa(declared)
	}
	cfg := workspace(t, append(append([]byte(nil), code...), tail...), header+"\nint f() { return 0; }\n")
	cfg.Function = Function{Name: "f", Source: "f.cpp", Address: 0x401000, Gap: 16, Flags: "-3"}
	return cfg
}

func writeSource(path, text string) error { return os.WriteFile(path, []byte(text), 0o600) }

func padding(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func objectOf(code []byte) []byte {
	return x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})
}

func TestAnOpenFunctionTakesItsSizeFromTheHeader(t *testing.T) {
	// Whatever follows the function in the target (padding, other code, data) is not the gate's business: it only notes it.
	for name, tail := range map[string][]byte{"padding": padding(9, 0xcc), "code": {0x55, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x53, 0x56, 0x57}} {
		cfg := openWorkspace(t, openCode, tail, 7)
		v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(openCode)})
		if err != nil || !v.Same || !strings.Contains(v.Reason, "7 bytes at 0x00401000") ||
			!strings.Contains(v.Reason, "bytes 7..16 follow the function (not verified)") {
			t.Fatalf("%s: verdict %+v, err %v", name, v, err)
		}
	}
}

func TestAFunctionWithTheWholeGapHasNoNote(t *testing.T) {
	cfg := openWorkspace(t, openCode, nil, 7)
	cfg.Function.Gap = 7
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(openCode)})
	if err != nil || !v.Same || strings.Contains(v.Reason, "follow") {
		t.Fatalf("verdict %+v, err %v", v, err)
	}
}

func TestADeclaredSizeBelowTheGapNeedsTheFunctionToEndInRet(t *testing.T) {
	// Both ret forms end a function: c3, and c2 with a 16-bit count.
	retStdcall := []byte{0x55, 0x8b, 0xec, 0x5d, 0xc2, 0x04, 0x00}
	cfg := openWorkspace(t, retStdcall, padding(9, 0xcc), 7)
	if v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(retStdcall)}); err != nil || !v.Same {
		t.Fatalf("a ret imm16 end: verdict %+v, err %v", v, err)
	}
	// A candidate that equals the first bytes of a longer function and stops before its ret is not the function.
	prefix := openCode[:5] // 55 8b ec 33 c0: no ret
	cfg = openWorkspace(t, openCode, padding(9, 0xcc), 5)
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(prefix)})
	if err != nil || v.Same || !strings.Contains(v.Reason, "does not end in ret at size 5") {
		t.Fatalf("a prefix: verdict %+v, err %v", v, err)
	}
	if strings.Contains(v.Reason, "0x55") || strings.Contains(v.Reason, "0x33") {
		t.Fatalf("the reason prints target bytes: %q", v.Reason)
	}
	// With the whole gap declared the ret rule is not needed: the exact comparison decides.
	cfg = openWorkspace(t, prefix, nil, 5)
	cfg.Function.Gap = 5
	if v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(prefix)}); err != nil || !v.Same {
		t.Fatalf("a function that fills its gap: verdict %+v, err %v", v, err)
	}
}

func TestTheExactSizeStillDecides(t *testing.T) {
	for name, code := range map[string][]byte{"shorter": openCode[:6], "longer": append(append([]byte(nil), openCode...), 0xc3)} {
		cfg := openWorkspace(t, openCode, padding(9, 0xcc), 7)
		v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(code)})
		if err != nil || v.Same || !strings.Contains(v.Reason, "size differs") {
			t.Fatalf("%s: verdict %+v, err %v", name, v, err)
		}
	}
}

func TestAnOpenFunctionNeedsAUsableDeclaredSize(t *testing.T) {
	cfg := openWorkspace(t, openCode, padding(9, 0xcc), 0)
	stub := &stubRunner{object: objectOf(openCode)}
	var re *RefusedError
	if _, err := Check(context.Background(), cfg, stub); !errors.As(err, &re) || !strings.Contains(err.Error(), "size=") || stub.name != "" {
		t.Fatalf("no size=: err %v, compiler ran %v", err, stub.name != "")
	}
	cfg = openWorkspace(t, openCode, padding(9, 0xcc), 17) // larger than the gap
	// A size past the gap is the source's fault, like a missing or bad size=: refused (exit 2), not an unusable argument (exit 3).
	if _, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(openCode)}); !errors.As(err, &re) || !strings.Contains(err.Error(), "gap") {
		t.Fatalf("a size past the gap: %v", err)
	}
	for _, bad := range []string{"0", "-3", "abc"} { // N < 1 is refused as a bad header
		cfg = openWorkspace(t, openCode, padding(9, 0xcc), 7)
		if err := writeSource("f.cpp", "// 0x00401000 OPEN flags=-3 size="+bad+"\nint f() { return 0; }\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(openCode)}); !errors.As(err, &re) {
			t.Errorf("size=%s: err %v", bad, err)
		}
	}
	cfg = openWorkspace(t, openCode, padding(9, 0xcc), 7)
	cfg.Function.Source = "../f.cpp"
	if _, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(openCode)}); err == nil {
		t.Fatal("an unsafe source path was read to find the size")
	}
}

func TestAMatchedEntryKeepsItsListedSize(t *testing.T) {
	cfg := workspace(t, body, "// 0x00401000 OPEN size=3\nint f() { return 0; }\n") // a header size is ignored when the list has one
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOf(body)})
	if err != nil || !v.Same || strings.Contains(v.Reason, "follow") {
		t.Fatalf("verdict %+v, err %v", v, err)
	}
}

func TestTheFunctionListAcceptsOpenEntries(t *testing.T) {
	open := "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 16\nsymbol = \"fn_1\"\n"
	list, err := ParseFunctions([]byte(open))
	if err != nil || len(list) != 1 || list[0].Gap != 16 || list[0].Size != 0 || list[0].Symbol != "fn_1" || list[0].Flags != "" {
		t.Fatalf("list = %+v, err %v", list, err)
	}
	for name, text := range map[string]string{
		"size and gap": "size = 6\n", "neither": "", "gap zero": "gap = 0\n", "negative gap": "gap = -4\n", "gap too large": "gap = 99999999\n",
	} {
		entry := "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\n" + text
		if name == "size and gap" {
			entry += "gap = 16\n"
		}
		if _, err := ParseFunctions([]byte(entry)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEndsInRet(t *testing.T) {
	for code, want := range map[string]bool{
		"\x55\xc3": true, "\xc3": true, "\x55\xc2\x04\x00": true, "\xc2\x00\x00": true,
		"": false, "\x55": false, "\xc2\x04": false, "\x55\x8b\xec": false, "\xc3\x90": false, "\xc2\x04\x00\x90": false,
	} {
		if got := endsInRet([]byte(code)); got != want {
			t.Errorf("endsInRet(%x) = %v, want %v", code, got, want)
		}
	}
}

// An open entry may say it is matched with a parent function. Either field alone, or any other lease, is refused.
func TestAnOpenEntryMayNameItsParent(t *testing.T) {
	entry := func(extra string) []byte {
		return []byte("[[function]]\nname = \"a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\ngap = 16\n" + extra)
	}
	list, err := ParseFunctions(entry("lease = \"with-parent\"\nparent = \"sw_00500000\"\n"))
	if err != nil || len(list) != 1 || list[0].Lease != "with-parent" || list[0].Parent != "sw_00500000" {
		t.Fatalf("list %+v, err %v", list, err)
	}
	for name, extra := range map[string]string{
		"a lease with no parent":     "lease = \"with-parent\"\n",
		"a parent with no lease":     "parent = \"sw_00500000\"\n",
		"another lease":              "lease = \"never\"\nparent = \"sw_00500000\"\n",
		"a parent that is the entry": "lease = \"with-parent\"\nparent = \"a\"\n",
	} {
		if _, err := ParseFunctions(entry(extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
