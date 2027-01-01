package x86gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

// stub writes a fixed object to the -o path and records the arguments it was given.
type stub struct {
	object []byte
	fail   error
	args   []string
}

func (s *stub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	s.args = args
	if s.fail != nil {
		return []byte("Error: syntax error\n"), s.fail
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			if err := os.WriteFile(p, s.object, 0o600); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

var code = []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}

const list = `[[function]]
name = "ww_00401000"
symbol = "f"
source = "src/f.cpp"
address = "0x00401000"
size = 10
flags = "-3"
`

// scratch builds the scratch tree the verify command runs in and moves into it.
func scratch(t *testing.T, source string) {
	t.Helper()
	t.Chdir(t.TempDir())
	for dir, files := range map[string]map[string][]byte{
		".reddington": {"functions.toml": []byte(list)},
		"src":         {"f.cpp": []byte(source)},
		".":           {"WIDGET.EXE": x86fixture.PE(0x400000, code)},
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			if err := os.WriteFile(dir+"/"+name, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func gateRun(t *testing.T, s *stub, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"--target", "WIDGET.EXE", "--function", "ww_00401000", "--compiler-dir", "cc"}, extra...)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, s)
	return code, out.String(), errb.String()
}

func oneLineOf(t *testing.T, s string) {
	t.Helper()
	if strings.Count(strings.TrimRight(s, "\n"), "\n") != 0 || !strings.HasSuffix(s, "\n") || strings.Contains(s, "\r") {
		t.Fatalf("output is not exactly one line: %q", s)
	}
}

func TestExitSame(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	got, out, errText := gateRun(t, s)
	if got != 0 || out != "SAME 10 bytes at 0x00401000 (resolved 0, masked 0)\n" || errText != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestExitDifferent(t *testing.T) {
	scratch(t, "int f() { return 1; }")
	other := append([]byte(nil), code...)
	other[1] = 0x89
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: other}})}
	got, out, _ := gateRun(t, s)
	if got != 1 || !strings.HasPrefix(out, "DIFFERENT byte 1 ") {
		t.Fatalf("exit %d, stdout %q", got, out)
	}
	oneLineOf(t, out)
	_, tail, found := strings.Cut(out, "; DISTANCE ")
	if !found {
		t.Fatalf("a DIFFERENT line must end with its distance, got %q", out)
	}
	if _, ok := gate.ParseDistance("DISTANCE " + strings.TrimSpace(tail)); !ok {
		t.Fatalf("the distance on %q does not parse", out)
	}
}

func TestMaxMasked(t *testing.T) {
	scratch(t, "int f() { return g(); }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code, Fixups: []int{4}}})}
	got, out, _ := gateRun(t, s)
	if got != 1 || !strings.Contains(out, "4 masked bytes exceed the limit of 0") {
		t.Fatalf("default: exit %d, stdout %q", got, out)
	}
	got, out, _ = gateRun(t, s, "--max-masked", "4")
	if got != 0 || out != "SAME 10 bytes at 0x00401000 (resolved 0, masked 4)\n" {
		t.Fatalf("limit 4: exit %d, stdout %q", got, out)
	}
}

func TestExitCompileFailed(t *testing.T) {
	scratch(t, "int f() {")
	got, out, _ := gateRun(t, &stub{fail: errors.New("exit status 2")})
	if got != 2 || !strings.HasPrefix(out, "COMPILE-FAILED ") || !strings.Contains(out, "syntax error") {
		t.Fatalf("exit %d, stdout %q", got, out)
	}
	oneLineOf(t, out)
}

func TestForbiddenSourceIsRefusedWithoutCompiling(t *testing.T) {
	for src, want := range map[string]string{
		"int f() { _emit(0x90); }": "forbidden token",
		// The target's function is not hand written, so inline assembly is forced assembly.
		"int f() { __asm { nop } }": "forced assembly is not allowed",
	} {
		scratch(t, src)
		s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
		got, out, _ := gateRun(t, s)
		if got != 2 || !strings.Contains(out, want) || s.args != nil {
			t.Fatalf("%q: exit %d, stdout %q, compiler ran: %v", src, got, out, s.args != nil)
		}
	}
}

func TestExitBadArguments(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	cases := map[string][]string{
		"no arguments":     {},
		"unknown flag":     {"--nonsense"},
		"stray argument":   {"--target", "WIDGET.EXE", "--function", "ww_00401000", "--compiler-dir", "cc", "extra"},
		"missing target":   {"--function", "ww_00401000", "--compiler-dir", "cc"},
		"unknown function": {"--target", "WIDGET.EXE", "--function", "nope", "--compiler-dir", "cc"},
		"unreadable exe":   {"--target", "gone.exe", "--function", "ww_00401000", "--compiler-dir", "cc"},
		"no function list": {"--target", "WIDGET.EXE", "--function", "ww_00401000", "--compiler-dir", "cc", "--functions", "gone.toml"},
		"bad runner":       {"--target", "WIDGET.EXE", "--function", "ww_00401000", "--compiler-dir", "cc", "--runner", "docker"},
		"bad max":          {"--target", "WIDGET.EXE", "--function", "ww_00401000", "--compiler-dir", "cc", "--max-masked", "x"},
	}
	for name, args := range cases {
		var out, errb bytes.Buffer
		got := run(args, &out, &errb, s)
		if got != 3 || out.Len() != 0 || !strings.HasPrefix(errb.String(), "ERROR ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, got, out.String(), errb.String())
		}
		oneLineOf(t, errb.String())
	}
}

func TestFlagsFileOverridesFunctionList(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	if got, _, _ := gateRun(t, s); got != 0 || !has(s.args, "-3") {
		t.Fatalf("without override: exit %d, args %v", got, s.args)
	}
	if err := os.WriteFile(".reddington/flags", []byte("-5 -O2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := gateRun(t, s); got != 0 || has(s.args, "-3") || !has(s.args, "-5") || !has(s.args, "-O2") {
		t.Fatalf("with override: exit %d, args %v", got, s.args)
	}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestASymbolMapOutsideTheImageIsRefusedBeforeCompiling(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	if err := os.WriteFile(".reddington/symbols.toml", []byte("[[symbol]]\nname = \"_x\"\naddress = \"0x00700000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, errText := gateRun(t, s, "--symbols", ".reddington/symbols.toml")
	if got != 3 || out != "" || !strings.Contains(errText, "outside every section") || s.args != nil {
		t.Fatalf("exit %d, stdout %q, stderr %q, compiled %v", got, out, errText, s.args)
	}
	if err := os.WriteFile(".reddington/symbols.toml", []byte("[[symbol]]\nname = \"_x\"\naddress = \"0x00401004\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, out, errText = gateRun(t, s, "--symbols", ".reddington/symbols.toml"); got != 0 {
		t.Fatalf("a map inside the image: exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestAMemberFunctionIsSelectedByTheCommandWhenItIsTheObjectsOnlyFunction(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	text := strings.Replace(list, `symbol = "f"`, `symbol = "fn_00401000"`, 1)
	if err := os.WriteFile(".reddington/functions.toml", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	one := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@Owner@$bdtr$qv", Code: code}})}
	if got, out, errText := gateRun(t, one); got != 0 || !strings.HasPrefix(out, "SAME 10 bytes") {
		t.Fatalf("one function: exit %d, stdout %q, stderr %q", got, out, errText)
	}
	two := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@Owner@$bdtr$qv", Code: code}, {Name: "@Owner@helper$qv", Code: code}})}
	if got, out, _ := gateRun(t, two); got != 1 || !strings.Contains(out, "2 code functions") {
		t.Fatalf("two functions: exit %d, stdout %q", got, out)
	}
}
