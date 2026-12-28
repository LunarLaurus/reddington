package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestABorlandProfileRunsAndSaysItCheckedNothing(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})}
	got, out, errText := gateRun(t, s, "--compiler", "borland-4.52")
	if got != 0 || out != "SAME 10 bytes at 0x00401000 (resolved 0, masked 0)\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	if errText != "NOTE compiler borland-4.52: not checkable, the profile has no measured comp.id\n" {
		t.Fatalf("stderr %q", errText)
	}
}

func TestAFrameProfileIsRefusedWithoutCompiling(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{}
	got, out, errText := gateRun(t, s, "--compiler", "watcom-10.6")
	if got != 3 || out != "" || !strings.Contains(errText, "cannot be used") || s.args != nil {
		t.Fatalf("exit %d, stdout %q, stderr %q, compiler run: %v", got, out, errText, s.args != nil)
	}
}

func TestAProfileThatClashesWithTheObjectFormatIsRefused(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{}
	got, _, errText := gateRun(t, s, "--compiler", "msvc-7.1", "--obj-format", "omf")
	if got != 3 || !strings.Contains(errText, "writes coff objects, not omf") || s.args != nil {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
}

func TestAnMSVCProfileNamesTheMissingCompilerFileBeforeCompiling(t *testing.T) {
	scratch(t, "int f() { return 0; }")
	s := &stub{}
	_, _, errText := gateRun(t, s, "--compiler", "msvc-7.1")
	if !strings.Contains(errText, "NOTE compiler msvc-7.1: not checkable, the target has no Rich header") {
		t.Fatalf("no evidence line: %q", errText)
	}
	if !strings.Contains(errText, "compiler profile \"msvc-7.1\"") || s.args != nil {
		t.Fatalf("the compiler ran or the missing directory was not reported: %q", errText)
	}
}
