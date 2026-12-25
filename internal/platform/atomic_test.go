package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomicReplacesContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "asset.bin")
	if err := WriteFileAtomic(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("got %q", got)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

// A secret written over a file that others could open ends up owner-only, with the new content and no temp file left.
func TestWriteFileAtomicOwnerOnlyReplacesALooseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "contributor.key")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil { //nolint:gosec // G306: the loose file is the point
		t.Fatal(err)
	}
	if err := CheckOwnerOnly(path); !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("the loose control file passed the check: %v", err)
	}
	for _, content := range []string{"new", "newer"} {
		if err := WriteFileAtomicOwnerOnly(path, []byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := CheckOwnerOnly(path); err != nil {
			t.Fatalf("after writing %q: %v", content, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != content { //nolint:gosec // G304: a test path
			t.Fatalf("got %q, %v", got, err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}
