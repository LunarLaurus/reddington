package x86gate

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestASearchTakesTheHeadersAlong(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("include/sub", 0o750); err != nil {
		t.Fatal(err)
	}
	const src = "class Port;\nstruct Box : public Base { int a; };\ntypedef unsigned long Colour;\n"
	if err := os.WriteFile("include/sub/a.h", []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := readHeaders([]string{"include"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Port", "Box", "Colour"} {
		if !slices.Contains(h.types, want) {
			t.Errorf("type %s is missing from %v", want, h.types)
		}
	}
	work := t.TempDir()
	t.Chdir(work)
	if err := h.copyHere(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(work, "include", "sub", "a.h")); err != nil || string(got) != src {
		t.Errorf("the copy is %q, %v", got, err)
	}
	if _, err := readHeaders([]string{"../elsewhere"}); err == nil {
		t.Error("a directory outside the tree was taken")
	}
}
