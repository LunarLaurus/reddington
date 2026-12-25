//go:build windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// On Windows a secret file that other accounts can open is refused, without echoing it. A file made by
// CreateOwnerOnly is read, and so is a loose file after the icacls command the refusal names, run as the docs say.
func TestFileKeyringRefusesALooseFileOnWindows(t *testing.T) {
	dir := t.TempDir()
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckOwnerOnly(loose); !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("the control file is owner-only already (%v): the test would compare nothing", err)
	}
	_, err := FileKeyring{Path: loose}.Get("a", "b")
	if !errors.Is(err, ErrNotOwnerOnly) || strings.Contains(err.Error(), "secret-value") || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("a loose file on Windows: %v", err)
	}

	owned := filepath.Join(dir, "owned")
	f, err := CreateOwnerOnly(owned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("tok-1\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := (FileKeyring{Path: owned}).Get("a", "b"); err != nil || got != "tok-1" {
		t.Fatalf("an owner-only file: %q, %v", got, err)
	}

	// The repair the refusal names, with %USERNAME% expanded as cmd would expand it.
	args := []string{loose, "/inheritance:r", "/grant:r", os.Getenv("USERNAME") + ":F"}
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil { //nolint:gosec // G204: a fixed tool on a test path
		t.Fatalf("icacls %v: %v %s", args, err, out)
	}
	if got, err := (FileKeyring{Path: loose}).Get("a", "b"); err != nil || got != "secret-value" {
		t.Fatalf("after the icacls repair: %q, %v", got, err)
	}
}
