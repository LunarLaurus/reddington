package x86gate

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

func TestFlagsFromHeaderFlag(t *testing.T) {
	scratch(t, "// 0x00401000 OPEN flags=-3 -O2\nint f() { return 0; }\n")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	if got, _, _ := gateRun(t, s); got != 0 || !has(s.args, "-3") || has(s.args, "-O2") {
		t.Fatalf("without the flag: exit %d, args %v", got, s.args)
	}
	if got, _, _ := gateRun(t, s, "--flags-from-header"); got != 0 || !has(s.args, "-O2") {
		t.Fatalf("with the flag: exit %d, args %v", got, s.args)
	}
	// The scratch tree's flags file still wins.
	if err := os.WriteFile(".reddington/flags", []byte("-5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := gateRun(t, s, "--flags-from-header"); got != 0 || !has(s.args, "-5") || has(s.args, "-O2") {
		t.Fatalf("with a flags file: exit %d, args %v", got, s.args)
	}
	// A header with a switch outside the allow list is refused (exit 2) and nothing is compiled.
	if err := os.Remove(".reddington/flags"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("src/f.cpp", []byte("// 0x00401000 OPEN flags=-3 -Ievil\nint f();\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s = &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	got, out, _ := gateRun(t, s, "--flags-from-header")
	if got != 2 || !strings.Contains(out, "source header") || s.args != nil {
		t.Fatalf("bad header: exit %d, stdout %q, compiler ran: %v", got, out, s.args != nil)
	}
}

func TestRegressAndStitchReadHeadersToo(t *testing.T) {
	s := regressTree(t, 1)
	if err := os.WriteFile("f0.cpp", []byte("// 0x00401000 OPEN flags=-3 -O2\nint f0() { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var seen []string
	rec := &argRecorder{inner: s, seen: &seen}
	if got, out, _ := regressRunWith(t, rec, "--flags-from-header"); got != 0 || !contains(seen, "-O2") {
		t.Fatalf("regress: exit %d, args %v\n%s", got, seen, out)
	}
	seen = nil
	if got, out, _ := stitchRunWith(t, rec, "--flags-from-header"); got != 0 || !contains(seen, "-O2") {
		t.Fatalf("stitch: exit %d, args %v\n%s", got, seen, out)
	}
}

// argRecorder wraps a runner and remembers every argument it was given.
type argRecorder struct {
	inner *listStub
	seen  *[]string
}

func (a *argRecorder) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	*a.seen = append(*a.seen, args...)
	return a.inner.Run(ctx, name, args)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func regressRunWith(t *testing.T, r gate.Runner, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc"}, extra...)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, r)
	return code, out.String(), errb.String()
}

func stitchRunWith(t *testing.T, r gate.Runner, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"stitch", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", "stitched.exe"}, extra...)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, r)
	return code, out.String(), errb.String()
}
