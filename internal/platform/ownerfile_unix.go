//go:build !windows

package platform

import (
	"fmt"
	"os"
)

// createOwnerOnly creates path with mode 0600; O_EXCL refuses an existing path, a symbolic link included.
func createOwnerOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the caller names the file
}

// checkOwnerOnly refuses a file with any group or other permission bit set.
func checkOwnerOnly(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("cannot read the permissions of %s: %w", path, err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s has mode %v: %w", path, perm, ErrNotOwnerOnly)
	}
	return nil
}
