package libmatch

import (
	"os"
	"path/filepath"
	"testing"
)

// The committed stores ship with releases, so a change of the store format must not leave them unreadable.
func TestEveryCommittedStoreDecodes(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "..", "signatures", "*", "*.sig.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no store below signatures/")
	}
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // G304: a file of this repository
		if err != nil {
			t.Fatal(err)
		}
		lib, err := DecodeStore(data)
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		if len(lib.Functions)+len(lib.Segments) == 0 {
			t.Errorf("%s: holds no function and no segment", file)
		}
		if filepath.Base(lib.Name) != lib.Name {
			t.Errorf("%s: the library name %q is a path", file, lib.Name)
		}
	}
}
