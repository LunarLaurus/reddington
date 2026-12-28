package x86gate

import (
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestIncludeDirFlagReachesTheCompilerBeforeItsOwnInclude(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	if err := os.MkdirAll("include", 0o750); err != nil {
		t.Fatal(err)
	}
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	got, out, errText := gateRun(t, s, "--include-dir", "include")
	if got != 0 || !strings.HasPrefix(out, "SAME ") || errText != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	joined := strings.Join(s.args, "|")
	if !strings.Contains(joined, "-Iinclude|-Icc/INCLUDE") {
		t.Fatalf("the project directory must come first: %q", s.args)
	}
}

func TestIncludeDirFlagCanBeRepeated(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	for _, d := range []string{"include", "more"} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	if got, _, errText := gateRun(t, s, "--include-dir", "include", "--include-dir", "more"); got != 0 {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
	if joined := strings.Join(s.args, "|"); !strings.Contains(joined, "-Iinclude|-Imore|") {
		t.Fatalf("both directories, in order: %q", s.args)
	}
}

func TestAnIncludeDirOutsideTheTreeIsABadArgumentNotACompile(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	got, _, errText := gateRun(t, s, "--include-dir", "../elsewhere")
	if got != 3 && got != 2 {
		t.Fatalf("exit %d, want a refusal (2 or 3), stderr %q", got, errText)
	}
	if s.args != nil {
		t.Fatalf("the compiler must not run, but got %q", s.args)
	}
}
