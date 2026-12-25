//go:build windows

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// sddlOf is the DACL of path as SDDL text.
func sddlOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// The DACL CreateOwnerOnly sets, checked by a route the production code does not use: icacls must list one entry, not
// inherited, for the current user, while a plain file in the same folder lists inherited entries.
func TestCreateOwnerOnlyDACLOnWindows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	f, err := CreateOwnerOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	// The check resolves SDDL account aliases (SY, LA, WD) through StringToSid, so an account that SDDL prints by alias
	// is still compared as a SID.
	if everyone, err := windows.StringToSid("WD"); err != nil || everyone.String() != "S-1-1-0" {
		t.Fatalf("the SDDL alias WD does not resolve to Everyone: %v", err)
	}
	if got, want := sddlOf(t, path), "D:P(A;;FA;;;"+sid.String()+")"; got != want {
		t.Errorf("DACL %q, want %q", got, want)
	}

	entries := icaclsEntries(t, path)
	if len(entries) != 1 || strings.Contains(entries[0], "(I)") || !strings.HasSuffix(entries[0], ":(F)") {
		t.Errorf("icacls lists %q, want one full-control entry that is not inherited", entries)
	}

	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("a plain 0600 file here has DACL %q", sddlOf(t, plain))
	if loose := icaclsEntries(t, plain); len(loose) == 0 || !strings.Contains(strings.Join(loose, " "), "(I)") {
		t.Errorf("the control file lists %q: expected inherited entries, so the check above may compare nothing", loose)
	}
}

// icaclsEntries runs icacls on path and returns its access entries, one per line, without the path.
func icaclsEntries(t *testing.T, path string) []string {
	t.Helper()
	out, err := exec.Command("icacls", path).Output() //nolint:gosec // G204: a fixed tool on a test path
	if err != nil {
		t.Fatalf("icacls: %v", err)
	}
	var entries []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), path))
		if strings.Contains(line, ":(") {
			entries = append(entries, line)
		}
	}
	return entries
}
