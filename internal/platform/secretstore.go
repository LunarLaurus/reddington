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

// FileKeyring is a read-only Keyring whose one secret is the content of the file Path, trimmed. Where the file system has
// permission bits, a file that group or others can read is refused. Errors name the path, never the content.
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
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("keyring file: %s must not be readable by group or others (mode 600)", k.Path)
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
