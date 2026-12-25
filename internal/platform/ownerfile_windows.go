//go:build windows

package platform

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// currentUserSID is the account the process runs as.
func currentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("cannot read the current user: %w", err)
	}
	return user.User.Sid, nil
}

// createOwnerOnly creates path with a protected DACL that allows the current user full access and no one else. The
// descriptor is part of the CreateFile call, so the file never exists with its folder's inherited ACL. CREATE_NEW
// refuses an existing path, and share mode 0 keeps other handles out while it is open.
func createOwnerOnly(path string) (*os.File, error) {
	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + sid.String() + ")")
	if err != nil {
		return nil, fmt.Errorf("cannot build an owner-only security descriptor: %w", err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa)) //nolint:gosec // G103: the size of the struct, the only use of unsafe here
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// checkOwnerOnly reads the file's DACL back and refuses it unless only the current user can open the file.
func checkOwnerOnly(path string) error {
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the ACL of %s: %w", path, err)
	}
	isUser := func(account string) bool {
		other, err := windows.StringToSid(account)
		return err == nil && other.Equals(user)
	}
	if err := checkOwnerOnlySDDL(sd.String(), isUser); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
