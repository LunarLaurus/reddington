package gate

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestHeaderBehindReadsTheTokenOnTheFunctionsOwnLine(t *testing.T) {
	src := []byte("// 0x00401000 MATCH flags=-3 size=10\nint a();\n// 0x0040100a MATCH flags=-3 size=7 behind=62\nint b();\n")
	if n, found, err := HeaderBehind(src, 0x40100a); err != nil || !found || n != 62 {
		t.Fatalf("HeaderBehind(b) = %d, %v, %v, want 62", n, found, err)
	}
	if n, found, err := HeaderBehind(src, 0x401000); err != nil || found || n != 0 {
		t.Fatalf("a line with no behind= is not found: %d, %v, %v", n, found, err)
	}
	if _, found, err := HeaderBehind(src, 0x500000); err != nil || found {
		t.Fatalf("an address with no header: %v, %v", found, err)
	}
}

func TestHeaderBehindRefusesWhatItCannotRead(t *testing.T) {
	for what, line := range map[string]string{
		"two tokens":    "// 0x00401000 MATCH size=10 behind=3 behind=4",
		"not a number":  "// 0x00401000 MATCH size=10 behind=x",
		"negative":      "// 0x00401000 MATCH size=10 behind=-3",
		"zero":          "// 0x00401000 MATCH size=10 behind=0",
		"too large":     "// 0x00401000 MATCH size=10 behind=5000",
		"empty":         "// 0x00401000 MATCH size=10 behind=",
		"a hex number":  "// 0x00401000 MATCH size=10 behind=0x3e",
		"a longer name": "// 0x00401000 MATCH size=10 ahead=3 behind=3x",
	} {
		if _, _, err := HeaderBehind([]byte(line+"\nint a();\n"), 0x401000); err == nil {
			t.Errorf("%s: %q was accepted", what, line)
		}
	}
}

// behindWorkspace is a target holding function a, then 7 bytes of unnamed code, with a source whose header may declare them.
func behindWorkspace(t *testing.T, header string) (Config, []byte, []byte) {
	t.Helper()
	extra := []byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3}
	cfg := workspace(t, append(append([]byte(nil), body...), extra...), header+"\nint a() { return 0; }\n")
	cfg.Function = Function{Name: "a", Source: "f.cpp", Address: 0x401000, Size: len(body), Flags: "-3"}
	return cfg, body, extra
}

func objectOfCompiled(code []byte) []byte {
	return x86fixture.OMF([]x86fixture.Func{{Name: "@a$qv", Code: code}})
}

func TestACompiledSymbolLongerByTheDeclaredBehindIsComparedWholeAgainstTheTarget(t *testing.T) {
	cfg, fn, extra := behindWorkspace(t, "// 0x00401000 MATCH flags=-3 size=10 behind=7")
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOfCompiled(append(append([]byte(nil), fn...), extra...))})
	if err != nil || !v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if !strings.Contains(v.Reason, "17 bytes") || !strings.Contains(v.Reason, "7 bytes behind") {
		t.Fatalf("the reason must say what was compared and how much was behind the function: %q", v.Reason)
	}
}

func TestTheBytesBehindAreVerifiedNotTrusted(t *testing.T) {
	cfg, fn, extra := behindWorkspace(t, "// 0x00401000 MATCH flags=-3 size=10 behind=7")
	other := append([]byte(nil), extra...)
	other[3] = 0x90
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOfCompiled(append(append([]byte(nil), fn...), other...))})
	if err != nil || v.Same {
		t.Fatalf("code behind the function that differs from the target must not pass: %+v, %v", v, err)
	}
	if v.Distance == nil || v.Distance.Bytes < 1 {
		t.Fatalf("the difference must show in the distance, got %+v", v.Distance)
	}
}

func TestWithoutBehindALongerSymbolIsStillASizeMismatch(t *testing.T) {
	cfg, fn, extra := behindWorkspace(t, "// 0x00401000 MATCH flags=-3 size=10")
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOfCompiled(append(append([]byte(nil), fn...), extra...))})
	if err != nil || v.Same || !strings.Contains(v.Reason, "size differs") {
		t.Fatalf("an undeclared extra must stay refused: %+v, %v", v, err)
	}
	// The refusal says what would declare it: a symbol longer than the function by 7 bytes may hold the file's own unnamed code.
	if !strings.Contains(v.Reason, "behind=7") {
		t.Errorf("the reason does not name the header token that declares the extra: %q", v.Reason)
	}
}

func TestTheDeclaredBehindMustEqualTheActualExtra(t *testing.T) {
	cfg, fn, extra := behindWorkspace(t, "// 0x00401000 MATCH flags=-3 size=10 behind=5")
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOfCompiled(append(append([]byte(nil), fn...), extra...))})
	if err != nil || v.Same || !strings.Contains(v.Reason, "size differs") {
		t.Fatalf("a behind that is not the real length must be refused: %+v, %v", v, err)
	}
}

func TestANearMissWithBehindIsMeasuredAgainstTheWholeExtent(t *testing.T) {
	cfg, fn, extra := behindWorkspace(t, "// 0x00401000 MATCH flags=-3 size=10 behind=7")
	longer := append(append(append([]byte(nil), fn...), extra...), 0x33, 0xc0)
	v, err := Check(context.Background(), cfg, &stubRunner{object: objectOfCompiled(longer)})
	if err != nil || v.Same || v.Distance == nil {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if v.Distance.Size != 2 {
		t.Fatalf("size distance = %d, want the 2 bytes over size plus behind", v.Distance.Size)
	}
}
