package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/lift"
)

const oneReturn = "int f(int a)\n{\n    return a;\n}\n"

// Each dialect gets the sources and the switches its own habits call for, from the same texts.
func TestDialectSourcesAreWhatTheDialectAsksFor(t *testing.T) {
	deadJump := []byte{0x8b, 0xc0, 0xeb, 0x00, 0xc3}
	plain := []byte{0x83, 0x3d, 0xc3}
	for _, tc := range []struct {
		name      string
		compiler  string
		flags     string
		code      []byte
		wantFlags string
		wantExts  string
	}{
		{"borland, a dead jump, a frame-less start", "borland-4.02", "-3", deadJump, "-3 -k-", ".cpp .cpp .c .c"},
		{"borland, plain code", "borland-4.02", "-3", []byte{0x55, 0xc3}, "-3", ".cpp .c"},
		{"borland, code not known", "borland-4.02", "-3", nil, "-3", ".cpp .c"},
		{"msc, a dead jump is not its habit", "msc-6.0-386", "/G3", deadJump, "/G3", ".cpp"},
		{"msvc, nothing", "msvc-6.0-8966", "/O2", plain, "/O2", ".cpp"},
		{"an unknown compiler", "gcc", "-O2", plain, "-O2", ".cpp"},
	} {
		sources, flags := dialectSources(lift.DialectFor(tc.compiler), tc.flags, tc.code, []string{oneReturn})
		var exts []string
		for _, s := range sources {
			exts = append(exts, s.ext)
		}
		if flags != tc.wantFlags || strings.Join(exts, " ") != tc.wantExts {
			t.Errorf("%s: flags %q and sources %q, want %q and %q", tc.name, flags, strings.Join(exts, " "), tc.wantFlags, tc.wantExts)
		}
	}
}

// A compiler older than bool is given the two negations in place of the cast, in every source, the C ones too.
func TestDialectSourcesSpellABoolForACompilerWithoutOne(t *testing.T) {
	text := "int f(int a)\n{\n    return (bool)a;\n}\n"
	for compiler, want := range map[string]string{"msc-6.0-386": "!!a", "borland-4.02": "!!a", "msvc-6.0-8966": "(bool)a"} {
		sources, _ := dialectSources(lift.DialectFor(compiler), "-3", nil, []string{text})
		for _, s := range sources {
			if !strings.Contains(s.text, want) || s.raw != text && s.ext == ".cpp" {
				t.Errorf("%s %s:\n%s", compiler, s.ext, s.text)
			}
		}
	}
}

// A string function asks a compiler that needs telling for its string instructions.
func TestDialectSourcesAddTheIntrinsicsSwitchOfACompilerThatNeedsIt(t *testing.T) {
	text := "#include <string.h>\nint f(char *a)\n{\n    return (int)strlen(a);\n}\n"
	if _, flags := dialectSources(lift.DialectFor("msc-6.0-386"), "/G3 /Os", nil, []string{text}); flags != "/G3 /Os /Oi" {
		t.Errorf("msc: %q", flags)
	}
	if _, flags := dialectSources(lift.DialectFor("msvc-6.0-8966"), "/O2", nil, []string{text}); flags != "/O2" {
		t.Errorf("msvc: %q", flags)
	}
}
