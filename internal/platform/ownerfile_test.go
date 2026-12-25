package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The SIDs here are made up; no real account is named.
const (
	testUser  = "S-1-5-21-1000000001-1000000002-1000000003-1001"
	otherUser = "S-1-5-21-1000000001-1000000002-1000000003-1002"
)

func isTestUser(sid string) bool { return sid == testUser }

// The SDDL decision runs on every OS, so Linux CI covers the rule Windows applies.
func TestCheckOwnerOnlySDDL(t *testing.T) {
	cases := []struct {
		name  string
		sddl  string
		valid bool
	}{
		{"one allow entry for the user, protected", "D:P(A;;FA;;;" + testUser + ")", true},
		{"two allow entries, both the user", "D:P(A;;FR;;;" + testUser + ")(A;;FW;;;" + testUser + ")", true},
		{"protected and auto-inherited flags", "D:PAI(A;;FA;;;" + testUser + ")", true},
		{"an owner part before the DACL", "O:" + testUser + "D:P(A;;FA;;;" + testUser + ")", true},

		{"no DACL at all", "O:" + testUser, false},
		{"a null DACL", "D:NO_ACCESS_CONTROL", false},
		{"an empty protected DACL", "D:P", false},
		{"not protected", "D:(A;;FA;;;" + testUser + ")", false},
		{"auto-inherited, not protected", "D:AI(A;;FA;;;" + testUser + ")", false},
		{"an inherited entry", "D:P(A;ID;FA;;;" + testUser + ")", false},
		{"an entry for another account", "D:P(A;;FA;;;" + testUser + ")(A;;FR;;;" + otherUser + ")", false},
		{"an entry for everyone", "D:P(A;;FA;;;" + testUser + ")(A;;FR;;;WD)", false},
		{"a deny entry", "D:P(D;;FA;;;" + otherUser + ")(A;;FA;;;" + testUser + ")", false},
		{"an object entry", "D:P(OA;;FA;;;" + testUser + ")", false},
		{"a short entry", "D:P(A;;FA;" + testUser + ")", false},
		{"an unclosed entry", "D:P(A;;FA;;;" + testUser, false},
		{"text after the entries", "D:P(A;;FA;;;" + testUser + ")S:(AU;FA;FA;;;WD)", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkOwnerOnlySDDL(tc.sddl, isTestUser)
			if tc.valid && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tc.valid && !errors.Is(err, ErrNotOwnerOnly) {
				t.Fatalf("got %v, want ErrNotOwnerOnly", err)
			}
		})
	}
}

// A file that fails the check after it is created is closed and removed, and the error is returned.
func TestCreateCheckedRemovesAFileThatFailsTheCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	failing := func(string) error { return ErrNotOwnerOnly }
	f, err := createChecked(path, os.Create, failing)
	if f != nil || !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("got %v, %v", f, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file that failed the check is still there")
	}
}

// CreateOwnerOnly makes a file that passes CheckOwnerOnly on every OS, refuses an existing path, and a plain file in
// the same folder does not pass: the check is not one that passes anything.
func TestCreateOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	f, err := CreateOwnerOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("seed\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckOwnerOnly(path); err != nil {
		t.Fatalf("a file CreateOwnerOnly made is not owner-only: %v", err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "seed\n" { //nolint:gosec // G304: a test path
		t.Fatalf("the owner cannot read the file back: %q %v", raw, err)
	}
	if _, err := CreateOwnerOnly(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("an existing path: %v, want os.ErrExist", err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil { //nolint:gosec // G306: the loose file is the point
		t.Fatal(err)
	}
	if err := CheckOwnerOnly(plain); !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("a plain file passed the owner-only check: %v", err)
	}
}
