package x86gate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/twins"
)

// A donor's function is read from the donor's program, and its addresses are judged against that program.
func TestRetargetReadsADonorFromItsOwnProgram(t *testing.T) {
	program := func(base uint32, code []byte) (twins.Reader, func(uint32) bool) {
		read := func(va uint32, n int) ([]byte, error) {
			if va != base || n != len(code) {
				return nil, fmt.Errorf("no code at 0x%08x", va)
			}
			return code, nil
		}
		return read, func(v uint32) bool { return v >= base&0xfff00000 && v < base&0xfff00000+0x100000 }
	}
	// push 0x14; call f; mov eax,[eax+0x14]; ret
	donorRead, inDonor := program(0x501000, []byte{0x6a, 0x14, 0xe8, 0xf9, 0x0f, 0x00, 0x00, 0x8b, 0x40, 0x14, 0xc3})
	read, inImage := program(0x402000, []byte{0x6a, 0x1c, 0xe8, 0xf9, 0x1f, 0x00, 0x00, 0x8b, 0x40, 0x1c, 0xc3})

	src := filepath.Join(t.TempDir(), "a_00501000.cpp")
	donor := "// 0x00501000 MATCH flags=/O2 size=11\n\nvoid fn_00501000() { fn_00502000(); }\n"
	if got := place(src, donor); got != "written" {
		t.Fatal(got)
	}
	out := t.TempDir()
	known := []twins.Known{{Address: 0x501000, Size: 11, Source: src, Read: donorRead, Contains: inDonor}}
	written, functions := retarget(t.TempDir(), out, read, inImage, known, []twins.Target{{Address: 0x402000, Size: 11}}, nil)
	if written != 1 || functions != 1 {
		t.Fatalf("written %d for %d functions", written, functions)
	}
	got, err := os.ReadFile(filepath.Join(out, candidateName(src, 0x402000))) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "void fn_00402000() { fn_00404000(); }") {
		t.Errorf("candidate:\n%s", got)
	}
}
