package headers

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Glob is filepath.Glob for a pattern below root, in which a `**` folder also stands for no folder or any number of them,
// as the module file's patterns are written ("src/**/*.cpp"). The paths come sorted, each once.
func Glob(root, pattern string) ([]string, error) {
	before, after, deep := strings.Cut(filepath.ToSlash(pattern), "**/")
	if !deep {
		return filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
	}
	found, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(before)))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, top := range found {
		err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return err
			}
			files, err := Glob(path, after)
			out = append(out, files...)
			return err
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
