package gate

import (
	"os"
	"path/filepath"
	"testing"
)

// A compile's directory links the tree's folders, and a compiler may name a source there in another case (C 7.0 writes
// it in lower case): the lookup must go through the link, or every line of the preprocessed text is untraceable.
func TestAFileIsFoundThroughALinkedFolderWhateverItsCase(t *testing.T) {
	tree, run := t.TempDir(), t.TempDir()
	want := filepath.Join(tree, "src", "simantw", "AddAnt.c")
	if err := os.MkdirAll(filepath.Dir(want), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(want, []byte("int f;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tree, "src"), filepath.Join(run, "src")); err != nil {
		t.Skipf("this host makes no symbolic links: %v", err)
	}
	for _, name := range []string{"src/simantw/addant.c", "SRC/SimAntW/ADDANT.C"} {
		if _, ok := foldedPath(run, name); !ok {
			t.Errorf("%s was not found", name)
		}
	}
}
