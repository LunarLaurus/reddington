package platform

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNotOwnerOnly reports a file that someone other than the current user could open.
var ErrNotOwnerOnly = errors.New("the file is not owner-only")

// noACLHint names the likely cause of a file with no usable DACL.
const noACLHint = "; a FAT, exFAT or network volume may keep no ACLs, so put the key on an NTFS volume"

// CreateOwnerOnly creates a new file at path that only the current user can open, and returns it open for writing. It
// refuses a path that exists (the error matches os.ErrExist). On Linux and macOS the file is created with mode 0600. On
// Windows, where a new file otherwise inherits its folder's ACL, it is created with a protected DACL that allows the
// current user alone, in the same call that creates it, so no other handle can be opened in between. Either way the
// protection is read back before the file is returned; a file that fails is closed and removed.
func CreateOwnerOnly(path string) (*os.File, error) {
	return createChecked(path, createOwnerOnly, CheckOwnerOnly)
}

// CheckOwnerOnly returns an error matching ErrNotOwnerOnly unless only the current user can open the file at path: on
// Linux and macOS no group or other permission bit is set; on Windows the DACL is protected from inheritance and its
// every entry allows the current user and no one else.
func CheckOwnerOnly(path string) error { return checkOwnerOnly(path) }

// createChecked creates path with create and checks it with check. A file that fails the check is closed (Windows
// cannot remove an open file) and removed.
func createChecked(path string, create func(string) (*os.File, error), check func(string) error) (*os.File, error) {
	f, err := create(path)
	if err != nil {
		return nil, err
	}
	if err := check(path); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

// checkOwnerOnlySDDL decides, from the SDDL text of a security descriptor's DACL, whether only the user can open the
// object. isUser reports whether an SDDL account string names the current user. It fails closed: the DACL must be
// present and protected, it must hold at least one entry, and every entry must be an allow entry, not inherited, for
// the user. A null DACL (which allows everyone), an empty one, a deny entry, any other account and any text it cannot
// read are all refused.
func checkOwnerOnlySDDL(sddl string, isUser func(sid string) bool) error {
	start := strings.Index(sddl, "D:")
	if start < 0 {
		return fmt.Errorf("%w: it has no DACL%s", ErrNotOwnerOnly, noACLHint)
	}
	rest := sddl[start+len("D:"):]
	open := strings.IndexByte(rest, '(')
	if open < 0 {
		return fmt.Errorf("%w: its DACL %q has no entries (a null DACL allows everyone)%s", ErrNotOwnerOnly, rest,
			noACLHint)
	}
	if flags := rest[:open]; !strings.Contains(flags, "P") {
		return fmt.Errorf("%w: its DACL is not protected from inheritance (flags %q)", ErrNotOwnerOnly, flags)
	}
	for aces := rest[open:]; aces != ""; {
		end := strings.IndexByte(aces, ')')
		if aces[0] != '(' || end < 0 {
			return fmt.Errorf("%w: unreadable DACL text %q", ErrNotOwnerOnly, aces)
		}
		fields := strings.Split(aces[1:end], ";")
		if len(fields) != 6 {
			return fmt.Errorf("%w: unreadable DACL entry %q", ErrNotOwnerOnly, aces[:end+1])
		}
		if fields[0] != "A" {
			return fmt.Errorf("%w: DACL entry %q is not an allow entry", ErrNotOwnerOnly, aces[:end+1])
		}
		if strings.Contains(fields[1], "ID") {
			return fmt.Errorf("%w: DACL entry %q is inherited", ErrNotOwnerOnly, aces[:end+1])
		}
		if !isUser(fields[5]) {
			return fmt.Errorf("%w: DACL entry %q allows an account other than the current user", ErrNotOwnerOnly,
				aces[:end+1])
		}
		aces = aces[end+1:]
	}
	return nil
}
