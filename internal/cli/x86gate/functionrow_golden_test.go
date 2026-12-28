package x86gate

import (
	"fmt"
	"strings"
	"testing"
)

// golden compares the function list a command wrote with the text it wrote before the one writer of the rows was made:
// every byte counts, because a list is read back by the next command and kept in a project's history.
func golden(t *testing.T, command, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s wrote\n%q\nwant\n%q", command, got, want)
	}
}

// tomlRow is a [[function]] table of the given lines, then an empty line, spelled out here and not by the writer under
// test.
func tomlRow(lines ...string) string { return "[[function]]\n" + strings.Join(lines, "\n") + "\n\n" }

// symbolRow is a row with all six keys, as draft, adopt, basedon and nearmiss write it.
func symbolRow(name, symbol, source string, address uint32, size int, flags string) string {
	return tomlRow(fmt.Sprintf("name = %q", name), fmt.Sprintf("symbol = %q", symbol), fmt.Sprintf("source = %q", source),
		fmt.Sprintf("address = \"0x%08x\"", address), fmt.Sprintf("size = %d", size), fmt.Sprintf("flags = %q", flags))
}
