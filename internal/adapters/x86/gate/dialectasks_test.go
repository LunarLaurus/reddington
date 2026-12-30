package gate

import (
	"slices"
	"testing"

	"reddington/internal/adapters/x86/family"
)

// A search asks Visual C++ and the 16-bit C compiler for line numbers and no other, and a run that does not ask for them
// is left as it was.
func TestLineNumbersAreAskedOfTheCompilersWhoseDialectNamesASwitch(t *testing.T) {
	for _, p := range family.Profiles {
		if !p.Runnable {
			continue
		}
		asked := slices.Contains(withLineInfo([]string{"/O2"}, p, true), "/Zd")
		if want := p.Family == "msvc" || p.Family == "msc16"; asked != want {
			t.Errorf("%s: /Zd asked %v, want %v", p.ID, asked, want)
		}
		if got := withLineInfo([]string{"/O2"}, p, false); len(got) != 1 {
			t.Errorf("%s: a run without lines got %v", p.ID, got)
		}
	}
}

// Visual C++ takes many spellings in one run, and every other compiler one.
func TestOnlyVisualCPlusPlusTakesManySpellingsInOneRun(t *testing.T) {
	cfg := workspace(t, []byte{0x8b, 0x41, 0x08, 0xc3}, "int f();")
	for _, p := range family.Profiles {
		if !p.Runnable {
			continue
		}
		cfg.Compiler, cfg.ObjFormat = p.ID, p.ObjFormat
		v, err := NewVariants(cfg, nil)
		if err != nil {
			t.Errorf("%s: %v", p.ID, err)
			continue
		}
		want := 1
		if p.Family == "msvc" {
			want = maxBatch
		}
		if v.Batch != want {
			t.Errorf("%s: batch %d, want %d", p.ID, v.Batch, want)
		}
	}
}
