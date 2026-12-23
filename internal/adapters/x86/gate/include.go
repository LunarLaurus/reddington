package gate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// checkIncludeDirs refuses an include directory the gate must not hand to the compiler. The directories come from the
// operator or the pinned command, never from the patch, but they still have to be plain: a relative path with no list
// separator, drive, switch or space, naming an existing directory that resolves inside the scratch tree. That tree is
// scanned for forbidden tokens headers included, so a header found there has been checked, and nothing outside it can be
// reached through the option.
func checkIncludeDirs(dirs []string) error {
	for _, dir := range dirs {
		switch {
		case dir == "":
			return fmt.Errorf("include directory is empty")
		case strings.HasPrefix(dir, "-"):
			return fmt.Errorf("include directory %q looks like a switch", dir)
		case filepath.IsAbs(dir) || strings.HasPrefix(dir, "/") || strings.HasPrefix(dir, `\`):
			return fmt.Errorf("include directory %q is absolute: it must be relative to the scratch tree", dir)
		case strings.ContainsAny(dir, ";:*?\"'<>| \t\r\n"):
			return fmt.Errorf("include directory %q holds a character that is not allowed in a plain relative path", dir)
		}
		if err := checkInsideTree(dir); err != nil {
			return fmt.Errorf("include directory: %w", err)
		}
		info, err := os.Stat(dir) //nolint:gosec // G703: dir was checked above: plain, relative and inside the scratch tree
		if err != nil || !info.IsDir() {
			return fmt.Errorf("include directory %q is not a directory in the scratch tree", dir)
		}
	}
	return nil
}
