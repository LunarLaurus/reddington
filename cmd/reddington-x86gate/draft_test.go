package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestDraftWritesAListThatSearchTakes(t *testing.T) {
	dir, _ := seedsFixture(t)
	t.Chdir(dir)
	args := []string{"draft", "--target", "T.EXE", "--table", "functions.csv", "--functions", "functions.toml", "--flags", "/O2", "--out", "drafts"}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, copyStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "4 of 4 functions drafted\n1 of them roughly, with a variable that nothing sets where the code was not understood\n") {
		t.Errorf("summary:\n%s", stdout.String())
	}
	got, err := os.ReadFile("drafts/src/tl_00401010.cpp")
	if err != nil || !strings.HasPrefix(string(got), "// 0x00401010 OPEN flags=/O2 size=4\ntypedef struct S1 S1;\n") || !strings.Contains(string(got), "return this->fc;") {
		t.Errorf("draft (%v):\n%s", err, got)
	}
	fns, err := gate.LoadFunctions("drafts/functions.toml", "")
	if err != nil || len(fns) < 3 {
		t.Errorf("%d entries (%v)", len(fns), err)
	}
	for _, f := range fns {
		if f.Address == 0x401000 {
			t.Error("a matched function was drafted")
		}
	}
	if refused, _ := os.ReadFile("drafts/refused.csv"); !strings.Contains(string(refused), "0x00401020,5,") {
		t.Errorf("refused.csv:\n%s", refused)
	}
	if c := run(args, &stdout, &stderr, copyStub{}); c != 3 {
		t.Errorf("an existing --out: exit %d, want 3", c)
	}
	args[len(args)-1] = filepath.Join(dir, "other")
	for _, without := range []int{1, 3, 7} {
		few := append(append([]string(nil), args[:without]...), args[without+2:]...)
		if c := run(few, &stdout, &stderr, copyStub{}); c != 3 {
			t.Errorf("without %s: exit %d, want 3", args[without], c)
		}
	}
}
