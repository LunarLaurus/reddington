package platform

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to path via a temp file in the same directory
// and renames it into place, so a crash or failed download never leaves a
// partially installed asset or config.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".reddington-tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// WriteFileAtomicOwnerOnly writes a secret to path the way WriteFileAtomic does, through a temp file in the same
// directory renamed into place, but the temp file is made by CreateOwnerOnly, so the secret is never in a file anyone
// else can open: mode 0600, or on Windows a protected DACL for the current user alone, which the rename keeps. path may
// already exist and is replaced. The result is read back with CheckOwnerOnly; a file that fails is removed, because a
// secret others can read must not stay in place.
func WriteFileAtomicOwnerOnly(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, tmpName, err := createOwnerOnlyTemp(dir)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if err := CheckOwnerOnly(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// createOwnerOnlyTemp makes a new owner-only file with a random name in dir.
func createOwnerOnlyTemp(dir string) (*os.File, string, error) {
	for range 10 {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, "", err
		}
		name := filepath.Join(dir, ".reddington-tmp-"+hex.EncodeToString(suffix[:]))
		f, err := CreateOwnerOnly(name)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", errors.New("cannot find a free temp file name in " + dir)
}
