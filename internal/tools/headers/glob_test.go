package headers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestADoubleStarStandsForNoFolderOrSeveral(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"src/a.cpp", "src/one/b.cpp", "src/one/two/c.cpp", "src/one/d.h", "other/e.cpp"} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for pattern, want := range map[string]string{
		"src/**/*.cpp":  "src/a.cpp src/one/b.cpp src/one/two/c.cpp",
		"src/*.cpp":     "src/a.cpp",
		"gone/**/*.cpp": "",
	} {
		files, err := Glob(root, pattern)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range files {
			rel, err := filepath.Rel(root, f)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, filepath.ToSlash(rel))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %s", pattern, got, want)
		}
	}
}
