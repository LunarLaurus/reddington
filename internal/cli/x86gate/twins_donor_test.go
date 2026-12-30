package x86gate

import (
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/twins"
)

// A donor's source is known by its absolute path, which is not joined to the project's root.
func TestWriteTwinReadsADonorsAbsoluteSource(t *testing.T) {
	out := t.TempDir()
	src := filepath.Join(t.TempDir(), "a_00401000.cpp")
	if got := place(src, "// 0x00401000 MATCH flags=/O1 size=1\n\nvoid fn_00401000() {}\n"); got != "written" {
		t.Fatal(got)
	}
	p := twins.Proposal{To: 0x402000, Size: 1, Matches: []twins.Match{{Known: twins.Known{Address: 0x401000, Size: 1, Source: src}}}}
	if _, _, status := writeTwin(t.TempDir(), out, p); status != "written" {
		t.Fatal(status)
	}
}
