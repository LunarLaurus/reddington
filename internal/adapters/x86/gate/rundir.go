package gate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// cleanRunDir fills dir, the directory an original compiler runs in, with what the scan read of the tree at root: its
// folders and the files at its top whose extension the scan reads. A compiler looks for more than sources where it runs
// (cl for its own passes, BCC32 for BCC32.CFG), and only the top of that directory is searched, so no such file of the
// tree is there to be found. source is the function's source, which is given too when it is at the top (an assembly
// source has an extension of its own). An entry that cannot be linked is copied, with the same rule.
func cleanRunDir(root, dir, source string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(strings.ToLower(name), scratchPrefix) || strings.EqualFold(name, ".git") {
			continue
		}
		from := filepath.Join(root, name)
		info, err := os.Stat(from) // a link to a folder counts as the folder, as it did when the compiler ran in the tree
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() && !scannedName(name) && !strings.EqualFold(name, filepath.Clean(source)) {
			continue
		}
		target, err := filepath.Abs(from)
		if err != nil {
			return err
		}
		if linkEntry(target, filepath.Join(dir, name)) == nil {
			continue
		}
		if err := copyScanned(from, filepath.Join(dir, name), info.IsDir()); err != nil {
			return err
		}
	}
	return nil
}

// scannedName reports whether the scan reads a file of this name.
func scannedName(name string) bool { return sourceExts[strings.ToLower(filepath.Ext(name))] }

// copyScanned copies the file from to to, or, for a folder, the files under it that the scan reads.
func copyScanned(from, to string, folder bool) error {
	if !folder {
		data, err := os.ReadFile(from) //nolint:gosec // G304: a file of the scanned tree
		if err != nil {
			return err
		}
		return os.WriteFile(to, data, 0o600) //nolint:gosec // G703: inside the gate's own scratch directory
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() && (!e.Type().IsRegular() || !scannedName(e.Name())) {
			continue
		}
		if err := copyScanned(filepath.Join(from, e.Name()), filepath.Join(to, e.Name()), e.IsDir()); err != nil {
			return err
		}
	}
	return nil
}
