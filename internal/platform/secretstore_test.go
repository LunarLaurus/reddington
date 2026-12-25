package platform

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnvKeyringReadsTheNamedVariable(t *testing.T) {
	k := EnvKeyring{Name: "BOT_TOKEN", Lookup: func(name string) string {
		if name == "BOT_TOKEN" {
			return "tok-123"
		}
		return ""
	}}
	got, err := k.Get("svc", "user")
	if err != nil || got != "tok-123" {
		t.Fatalf("got %q, %v", got, err)
	}
	if err := k.Set("svc", "user", "x"); err == nil {
		t.Fatal("an environment keyring is read only")
	}
	if err := k.Delete("svc", "user"); err == nil {
		t.Fatal("an environment keyring is read only")
	}
}

func TestEnvKeyringErrorsNameTheVariableNotAValue(t *testing.T) {
	k := EnvKeyring{Name: "BOT_TOKEN", Lookup: func(string) string { return "" }}
	_, err := k.Get("svc", "user")
	if err == nil || !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "BOT_TOKEN") {
		t.Fatalf("an unset variable must be ErrNotFound naming it: %v", err)
	}
	if _, err := (EnvKeyring{Lookup: func(string) string { return "" }}).Get("a", "b"); err == nil {
		t.Fatal("an environment keyring with no variable name must fail")
	}
}

func TestFileKeyringReadsAndTrims(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := WriteFileAtomicOwnerOnly(path, []byte("  tok-123\r\n")); err != nil {
		t.Fatal(err)
	}
	got, err := FileKeyring{Path: path}.Get("svc", "user")
	if err != nil || got != "tok-123" {
		t.Fatalf("got %q, %v", got, err)
	}
	if err := (FileKeyring{Path: path}).Set("a", "b", "c"); err == nil {
		t.Fatal("a file keyring is read only")
	}
}

// Both sides of the Windows rule run on every OS, with the OS and the DACL check replaced: a refusal names icacls and
// matches ErrNotOwnerOnly, a pass reads the file.
func TestFileKeyringAppliesTheWindowsRuleOnEveryOS(t *testing.T) {
	savedOS, savedCheck := secretGOOS, windowsOwnerOnly
	t.Cleanup(func() { secretGOOS, windowsOwnerOnly = savedOS, savedCheck })
	secretGOOS = "windows"
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	windowsOwnerOnly = func(string) error { return ErrNotOwnerOnly }
	_, err := FileKeyring{Path: path}.Get("a", "b")
	if !errors.Is(err, ErrNotOwnerOnly) || !strings.Contains(err.Error(), "icacls") ||
		strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("a refused file: %v", err)
	}
	windowsOwnerOnly = func(string) error { return nil }
	if got, err := (FileKeyring{Path: path}).Get("a", "b"); err != nil || got != "secret-value" {
		t.Fatalf("a passing file: %q, %v", got, err)
	}
}

func TestFileKeyringRefusesBadFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := (FileKeyring{Path: filepath.Join(dir, "absent")}).Get("a", "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing file must be ErrNotFound: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	if err := WriteFileAtomicOwnerOnly(empty, []byte("\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileKeyring{Path: empty}).Get("a", "b"); err == nil {
		t.Fatal("an empty file must fail")
	}
	if _, err := (FileKeyring{}).Get("a", "b"); err == nil {
		t.Fatal("no path must fail")
	}
	if runtime.GOOS == "windows" {
		return
	}
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("secret-value"), 0o644); err != nil { //nolint:gosec // the test makes a loose file on purpose
		t.Fatal(err)
	}
	_, err := FileKeyring{Path: loose}.Get("a", "b")
	if err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("a file readable by others must be refused without echoing it: %v", err)
	}
}
