package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestLibmapPlacesALibrarysModulesInASegmentOfA16BitProgram(t *testing.T) {
	dir := t.TempDir()
	first := []byte{0x55, 0x8b, 0xec, 0xb8, 0x00, 0x00, 0x5d, 0xcb}
	second := []byte{0x56, 0x57, 0x33, 0xc0, 0x5f, 0x5e, 0xcb, 0x90}
	lib := x86fixture.Library(
		x86fixture.OMF16(x86fixture.Module16{Name: "first", Code: first,
			Refs: []x86fixture.Ref16{{Offset: 4, Loc: x86fixture.OMFOffset16, Symbol: "_x"}}}),
		x86fixture.OMF16(x86fixture.Module16{Name: "second", Code: second}),
		x86fixture.OMF16(x86fixture.Module16{Name: "absent", Code: bytes.Repeat([]byte{0x41}, 9)}),
	)
	code := bytes.Repeat([]byte{0xcc}, 48)
	copy(code[0:], []byte{0x55, 0x8b, 0xec, 0xb8, 0x10, 0x00, 0x5d, 0xcb})
	copy(code[8:], second)
	exe := x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: bytes.Repeat([]byte{0x90}, 16)},
		{Code: true, Data: code}}, nil, nil, nil)
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exePath, libPath := write("GAME.EXE", exe), write("CLIB.LIB", lib)
	var stdout, stderr bytes.Buffer
	got := run([]string{"libmap", "--target", exePath, "--segment", "2", "--lib", libPath}, &stdout, &stderr, nil)
	out := stdout.String()
	if got != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d (a module the program did not link is no failure), stderr %q, stdout %q", got,
			stderr.String(), out)
	}
	for _, want := range []string{
		"PLACED first first_TEXT 8 bytes at 2:0000",
		"PLACED second second_TEXT 8 bytes at 2:0008",
		"ABSENT absent absent_TEXT 9 bytes",
		"3 code segments of 3 modules: 2 placed, 0 ambiguous, 1 absent, 0 too short, 0 unreadable",
		"covered: 2:0000-2:0010 (16 bytes)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	stdout.Reset()
	missing := []string{"libmap", "--target", exePath, "--segment", "9", "--lib", libPath}
	if got := run(missing, &stdout, &stderr, nil); got != 3 {
		t.Errorf("a segment the program does not have: exit %d", got)
	}
}
