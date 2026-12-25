package platform

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// errReadOnly is what Set and Delete return on a store the operator fills from outside the process.
var errReadOnly = errors.New("this credential store is read only")

// EnvKeyring is a read-only Keyring whose one secret is the environment variable Name. The service and user a caller asks
// for are ignored: the operator named the variable. Errors name the variable, never its value.
type EnvKeyring struct {
	// Name is the environment variable that holds the secret.
	Name string
	// Lookup reads the environment. Nil means os.Getenv.
	Lookup func(string) string
}

// Get returns the variable's value.
func (k EnvKeyring) Get(_, _ string) (string, error) {
	if k.Name == "" {
		return "", errors.New("keyring env: no variable name configured")
	}
	lookup := k.Lookup
	if lookup == nil {
		lookup = os.Getenv
	}
	secret := strings.TrimSpace(lookup(k.Name))
	if secret == "" {
		return "", fmt.Errorf("keyring env: variable %s is not set: %w", k.Name, ErrNotFound)
	}
	return secret, nil
}

// Set is refused: the environment is the operator's.
func (EnvKeyring) Set(_, _, _ string) error { return fmt.Errorf("keyring env set: %w", errReadOnly) }

// Delete is refused: the environment is the operator's.
func (EnvKeyring) Delete(_, _ string) error { return fmt.Errorf("keyring env delete: %w", errReadOnly) }

// secretGOOS and windowsOwnerOnly are the OS and the Windows check CheckSecretFile uses. Tests replace them to run both
// sides on every OS.
var (
	secretGOOS       = runtime.GOOS
	windowsOwnerOnly = CheckOwnerOnly
)

// CheckSecretFile returns an error unless only the current user can read the secret file at path. On Linux and macOS a
// group or other permission bit is refused (the file is followed through a symbolic link, as a mounted container secret
// often is). On Windows the DACL must be owner-only (CheckOwnerOnly). A refusal matches ErrNotOwnerOnly and names the
// command that fixes it; no error repeats the file's content.
func CheckSecretFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot stat %s", path)
	}
	return checkSecretFile(path, info)
}

// checkSecretFile is CheckSecretFile for a file already stated.
func checkSecretFile(path string, info os.FileInfo) error {
	if secretGOOS == "windows" {
		err := windowsOwnerOnly(path)
		if errors.Is(err, ErrNotOwnerOnly) {
			return fmt.Errorf("%s can be opened by other accounts; make it owner-only with "+
				`icacls "%s" /inheritance:r /grant:r "%%USERNAME%%:F" and replace the secret if others may have read it: %w`,
				path, path, err)
		}
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be readable by group or others; run chmod 600 on it: %w", path, ErrNotOwnerOnly)
	}
	return nil
}

// FileKeyring is a read-only Keyring whose one secret is the content of the file Path, trimmed. A file that someone
// other than the current user can read is refused (CheckSecretFile: permission bits on Linux and macOS, the DACL on
// Windows). Errors name the path, never the content.
type FileKeyring struct {
	// Path is the file that holds the secret.
	Path string
}

// Get returns the file's trimmed content.
func (k FileKeyring) Get(_, _ string) (string, error) {
	if k.Path == "" {
		return "", errors.New("keyring file: no path configured")
	}
	info, err := os.Stat(k.Path)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("keyring file: %s does not exist: %w", k.Path, ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("keyring file: cannot stat %s", k.Path)
	}
	if err := checkSecretFile(k.Path, info); err != nil {
		return "", fmt.Errorf("keyring file: %w", err)
	}
	raw, err := os.ReadFile(k.Path)
	if err != nil {
		return "", fmt.Errorf("keyring file: cannot read %s", k.Path)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return "", fmt.Errorf("keyring file: %s is empty", k.Path)
	}
	return secret, nil
}

// Set is refused: the file is the operator's.
func (FileKeyring) Set(_, _, _ string) error { return fmt.Errorf("keyring file set: %w", errReadOnly) }

// Delete is refused: the file is the operator's.
func (FileKeyring) Delete(_, _ string) error {
	return fmt.Errorf("keyring file delete: %w", errReadOnly)
}
