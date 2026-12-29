package x86gate

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// declaredType matches the name a header gives a type: a class, structure, union or enumeration, or a typedef.
var declaredType = regexp.MustCompile(`\b(?:class|struct|union|enum)\s+(\w+)\s*[:{;]|\btypedef\b[^;{()]*?\b(\w+)\s*;`)

// projectHeaders is what a search needs from the include directories: the files, to compile with them in its own working
// directory, and the type names, to read a source that uses them.
type projectHeaders struct {
	files map[string][]byte
	types []string
}

// readHeaders reads the include directories. They are relative to the directory the run starts in, as the gate wants them.
func readHeaders(dirs []string) (projectHeaders, error) {
	h := projectHeaders{files: map[string][]byte{}}
	for _, dir := range dirs {
		if !filepath.IsLocal(filepath.FromSlash(dir)) {
			return h, fmt.Errorf("include directory %q is not inside the tree", dir)
		}
		err := filepath.WalkDir(filepath.FromSlash(dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			raw, err := os.ReadFile(path) //nolint:gosec // G304: a regular file below an include directory of the tree
			if err != nil {
				return err
			}
			h.files[path] = raw
			if ext := strings.ToLower(filepath.Ext(path)); ext == ".h" || ext == ".hpp" {
				for _, m := range declaredType.FindAllStringSubmatch(string(raw), -1) {
					h.types = append(h.types, m[1]+m[2])
				}
			}
			return nil
		})
		if err != nil {
			return h, fmt.Errorf("include directory %q: %w", dir, err)
		}
	}
	return h, nil
}

// copyHere writes the headers below the current directory, at the paths they had.
func (h projectHeaders) copyHere() error {
	for path, raw := range h.files {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}
