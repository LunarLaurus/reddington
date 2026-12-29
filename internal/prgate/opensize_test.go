package prgate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// fixtureTarget writes a program whose function at 0x00401100 is size bytes long, with a return as its last byte, and is
// padded from there to the next function.
func fixtureTarget(t *testing.T, size int) string {
	t.Helper()
	text := make([]byte, 0x180)
	for i := range text {
		text[i] = 0xcc
	}
	for i := 0x100; i < 0x100+size-1; i++ {
		text[i] = 0x40 // inc eax
	}
	text[0x100+size-1] = 0xc3
	path := filepath.Join(t.TempDir(), "target.exe")
	if err := os.WriteFile(path, x86fixture.PE(0x00400000, text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestShownSize(t *testing.T) {
	pad := func(code ...byte) []byte { return append(code, 0xcc, 0x90, 0xcc) }
	table := []byte{0xff, 0x24, 0x85, 0x08, 0x10, 0x40, 0x00, 0xc3, 0x07, 0x10, 0x40, 0x00}
	for _, c := range []struct {
		name string
		code []byte
		mode int
		want int
	}{
		{"return", pad(0x40, 0xc3), 32, 2},
		{"return that releases arguments", pad(0xc2, 0x08, 0x00), 32, 3},
		{"early return does not end it", pad(0x74, 0x01, 0xc3, 0x40, 0xc3), 32, 5},
		{"a padding value as the last operand byte", pad(0xeb, 0xcc), 32, 2},
		{"jump table", pad(table...), 32, len(table)},
		{"no padding", []byte{0x40, 0xc3}, 32, 2},
		{"16-bit far return", pad(0x55, 0xcb), 16, 2},
		{"ends in no end", pad(0x40, 0x40), 32, 0},
		{"only padding", pad(), 32, 0},
		{"a function the list missed", pad(0x40, 0xc3, 0xcc, 0xcc, 0x40, 0xc3), 32, 0},
		{"zeros are not padding", []byte{0xc3, 0x00, 0x00}, 32, 0},
		{"cut instruction", []byte{0x40, 0xe9, 0x01}, 32, 0},
	} {
		if got := shownSize(c.code, 0x00401000, c.mode); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestAFirstSourceDeclaresTheSizeTheBytesShow(t *testing.T) {
	target := fixtureTarget(t, 32)
	for name, c := range map[string]struct {
		head    string
		refused bool
	}{
		"right":       {opened, false},
		"understated": {strings.Replace(opened, "size=32", "size=4", 1), true},
		"overstated":  {strings.Replace(opened, "size=32", "size=48", 1), true},
		"left out":    {strings.Replace(opened, " size=32", "", 1), true},
	} {
		r := newRepo(t)
		job := r.gather(r.head(func() { r.write("src/b.cpp", c.head) }))
		if err := job.checkSizes(target); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(job.Refusals, "\n")
		if c.refused != strings.Contains(got, "must declare size=32") {
			t.Errorf("%s: refusals %q", name, got)
		}
	}
}

func TestEvaluateRefusesAnUnderstatedFirstSource(t *testing.T) {
	r := newRepo(t)
	head := r.head(func() { r.write("src/b.cpp", strings.Replace(opened, "size=32", "size=4", 1)) })
	e := &engine{}
	gater := container(t, e)
	v := &Verifier{Clone: r.clone(), Gater: gater, Lists: lists, Target: fixtureTarget(t, 32)}
	decision, err := v.Evaluate(context.Background(), r.base, head)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Passed || !strings.Contains(strings.Join(decision.Refusals, "\n"), "must declare size=32") || len(e.calls) != 0 {
		t.Errorf("passed %t, refusals %q, %d runs", decision.Passed, decision.Refusals, len(e.calls))
	}
}

func TestATargetThatCannotBeReadAnswersNothing(t *testing.T) {
	r := newRepo(t)
	job := r.gather(r.head(func() { r.write("src/b.cpp", opened) }))
	if err := job.checkSizes(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("no error")
	}
}
