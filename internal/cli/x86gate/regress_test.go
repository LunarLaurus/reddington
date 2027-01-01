package x86gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"reddington/internal/adapters/x86/x86fixture"
)

// listStub compiles by source name and tracks overlapping compiles.
type listStub struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    map[string]bool
	running int
	peak    int
	delay   time.Duration
	// hold makes each compile wait, up to holdLimit, until that many compiles are running, so the measured peak reaches the
	// pool's bound however slowly the workers start. A pool larger than hold still shows a higher peak, and a smaller one a
	// lower one.
	hold int
}

const holdLimit = 5 * time.Second

func (s *listStub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	src := args[len(args)-1]
	s.mu.Lock()
	s.running++
	s.peak = max(s.peak, s.running)
	s.mu.Unlock()
	for deadline := time.Now().Add(holdLimit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		s.mu.Lock()
		reached := s.peak >= s.hold
		s.mu.Unlock()
		if reached {
			break
		}
	}
	time.Sleep(s.delay)
	s.mu.Lock()
	s.running--
	s.mu.Unlock()
	if s.fail[src] {
		return []byte("Error: syntax error"), errors.New("exit status 1")
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			return nil, os.WriteFile(p, s.objects[src], 0o600)
		}
	}
	return nil, errors.New("no -o argument")
}

func fnCode(i int) []byte { return []byte{0xb0, byte(i), 0xc3} }

// regressTree writes a scratch tree with n three-byte functions back to back from 0x401000.
func regressTree(t *testing.T, n int) *listStub {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(".reddington", 0o755); err != nil {
		t.Fatal(err)
	}
	stub := &listStub{objects: map[string][]byte{}, fail: map[string]bool{}}
	var image []byte
	var list strings.Builder
	for i := 0; i < n; i++ {
		image = append(image, fnCode(i)...)
		src := fmt.Sprintf("f%d.cpp", i)
		if err := os.WriteFile(src, []byte(fmt.Sprintf("int f%d() { return 0; }", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		stub.objects[src] = x86fixture.OMF([]x86fixture.Func{{Name: fmt.Sprintf("@f%d$qv", i), Code: fnCode(i)}})
		fmt.Fprintf(&list, "[[function]]\nname = \"f%d\"\nsource = \"%s\"\naddress = \"0x%08x\"\nsize = 3\nflags = \"-3\"\n\n", i, src, 0x401000+3*i)
	}
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, image), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".reddington/functions.toml", []byte(list.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return stub
}

func regressRun(t *testing.T, s *listStub, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc"}, extra...)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, s)
	return code, out.String(), errb.String()
}

func TestRegressAllSame(t *testing.T) {
	s := regressTree(t, 3)
	got, out, errText := regressRun(t, s)
	want := "f0 0x00401000 3 SAME 3 bytes at 0x00401000 (resolved 0, masked 0)\n" +
		"f1 0x00401003 3 SAME 3 bytes at 0x00401003 (resolved 0, masked 0)\n" +
		"f2 0x00401006 3 SAME 3 bytes at 0x00401006 (resolved 0, masked 0)\n" +
		"3 functions: 3 SAME, 0 DIFFERENT, 0 refused, 0 compile failed, 0 resolved references, 0 masked\n"
	if got != 0 || out != want || errText != "" {
		t.Fatalf("exit %d\nstdout %q\nwant   %q\nstderr %q", got, out, want, errText)
	}
}

func TestRegressExitCodePrecedence(t *testing.T) {
	differs := x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	cases := []struct {
		name  string
		setup func(*listStub)
		want  int
		lines []string
	}{
		{"one different", func(s *listStub) { s.objects["f1.cpp"] = differs }, 1,
			[]string{"f1 0x00401003 3 DIFFERENT byte 1 ", "; DISTANCE order=",
				"3 functions: 2 SAME, 1 DIFFERENT, 0 refused, 0 compile failed,"}},
		{"compile failure", func(s *listStub) { s.fail["f1.cpp"] = true }, 2,
			[]string{"f1 0x00401003 3 COMPILE-FAILED ", "3 functions: 2 SAME, 0 DIFFERENT, 0 refused, 1 compile failed,"}},
		{"different and compile failure", func(s *listStub) { s.objects["f0.cpp"] = differs; s.fail["f1.cpp"] = true }, 2, nil},
		{"setup error", func(s *listStub) {}, 3, []string{"f2 0x00409000 3 ERROR "}},
	}
	for _, c := range cases {
		s := regressTree(t, 3)
		c.setup(s)
		if c.name == "setup error" {
			list, _ := os.ReadFile(".reddington/functions.toml")
			if err := os.WriteFile(".reddington/functions.toml",
				[]byte(strings.Replace(string(list), "0x00401006", "0x00409000", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got, out, _ := regressRun(t, s)
		if got != c.want {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, got, c.want, out)
		}
		for _, l := range c.lines {
			if !strings.Contains(out, l) {
				t.Errorf("%s: output lacks %q\n%s", c.name, l, out)
			}
		}
	}
	// A different function plus a setup error: 3 wins over 1.
	s := regressTree(t, 3)
	s.objects["f0.cpp"] = differs
	list, _ := os.ReadFile(".reddington/functions.toml")
	if err := os.WriteFile(".reddington/functions.toml", []byte(strings.Replace(string(list), "0x00401006", "0x00409000", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := regressRun(t, s); got != 3 {
		t.Errorf("setup error and different: exit %d, want 3", got)
	}
}

func TestRegressRefusedSource(t *testing.T) {
	s := regressTree(t, 2)
	if err := os.WriteFile("f1.cpp", []byte("int f1() { __asm nop }"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ := regressRun(t, s)
	if got != 2 || !strings.Contains(out, "REFUSED source refused") || !strings.Contains(out, "2 functions: 0 SAME, 0 DIFFERENT, 2 refused, 0 compile failed,") {
		t.Fatalf("exit %d\n%s", got, out)
	}
}

func TestRegressJobsAreBounded(t *testing.T) {
	for _, c := range []struct {
		arg      string
		wantPeak int
	}{{"1", 1}, {"2", 2}, {"99", 4}} {
		s := regressTree(t, 12)
		s.delay = 20 * time.Millisecond
		s.hold = c.wantPeak
		if got, out, _ := regressRun(t, s, "--jobs", c.arg); got != 0 {
			t.Fatalf("--jobs %s: exit %d\n%s", c.arg, got, out)
		}
		if s.peak != c.wantPeak {
			t.Errorf("--jobs %s: %d compiles at once, want %d", c.arg, s.peak, c.wantPeak)
		}
	}
	s := regressTree(t, 2)
	if got, _, _ := regressRun(t, s); got != 0 || s.peak > 2 {
		t.Errorf("default jobs: exit %d, peak %d", got, s.peak)
	}
	for _, bad := range []string{"0", "-1", "x"} {
		var out, errb bytes.Buffer
		if got := run([]string{"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--jobs", bad}, &out, &errb, s); got != 3 {
			t.Errorf("--jobs %s: exit %d, want 3", bad, got)
		}
	}
}

func TestRegressBadArguments(t *testing.T) {
	s := regressTree(t, 1)
	for name, args := range map[string][]string{
		"no target":       {"regress", "--compiler-dir", "cc"},
		"no compiler dir": {"regress", "--target", "WIDGET.EXE"},
		"unknown flag":    {"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--function", "f0"},
		"stray argument":  {"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "extra"},
		"no list":         {"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--functions", "gone.toml"},
	} {
		var out, errb bytes.Buffer
		if got := run(args, &out, &errb, s); got != 3 || out.Len() != 0 || !strings.HasPrefix(errb.String(), "ERROR ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, got, out.String(), errb.String())
		}
	}
}

func TestRegressUsesPinsAndSymbols(t *testing.T) {
	s := regressTree(t, 2)
	list, _ := os.ReadFile(".reddington/functions.toml")
	if got, _, errText := regressRun(t, s, "--functions-sha256", sumHex([]byte("other"))); got != 3 || !strings.Contains(errText, "pinned SHA-256") {
		t.Fatalf("wrong pin: exit %d, stderr %q", got, errText)
	}
	if got, _, _ := regressRun(t, s, "--functions-sha256", sumHex(list)); got != 0 {
		t.Fatalf("right pin: exit %d", got)
	}
	if got, _, errText := regressRun(t, s, "--strict-paths"); got != 3 || !strings.Contains(errText, "inside the scratch tree") {
		t.Fatalf("strict paths: exit %d, stderr %q", got, errText)
	}
}

func TestRegressSummaryCountsResolvedAndMasked(t *testing.T) {
	s := regressTree(t, 2)
	// f0 calls a mapped symbol, f1 an unmapped one; the target bytes are the call-free originals, so patch the image.
	code0 := []byte{0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3} // call 0x402000 from 0x401000
	code1 := []byte{0xe8, 0, 0, 0, 0, 0xc3}
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, append(append([]byte(nil), code0...), code1...)), 0o600); err != nil {
		t.Fatal(err)
	}
	list := "[[function]]\nname = \"f0\"\nsource = \"f0.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n\n" +
		"[[function]]\nname = \"f1\"\nsource = \"f1.cpp\"\naddress = \"0x00401006\"\nsize = 6\nflags = \"-3\"\n"
	if err := os.WriteFile(".reddington/functions.toml", []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	s.objects["f0.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f0$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "@fn_00402000$qv", Rel: true}}}})
	s.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: code1,
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "@other$qv", Rel: true}}}})
	got, out, _ := regressRun(t, s, "--symbols-from-names", "--max-masked", "4")
	want := "2 functions: 2 SAME, 0 DIFFERENT, 0 refused, 0 compile failed, 1 resolved references, 4 masked\n"
	if got != 0 || !strings.HasSuffix(out, want) {
		t.Fatalf("exit %d\n%s", got, out)
	}
}
