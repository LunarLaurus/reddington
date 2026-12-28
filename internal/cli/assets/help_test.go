package assets

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestHelpNeverActsAndNamesTheFlags asks for help for the program and each command, in an empty folder.
func TestHelpNeverActsAndNamesTheFlags(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"help"}, "-manifest"},
		{[]string{"--help"}, "-manifest"},
		{[]string{"-h"}, "-manifest"},
		{[]string{"help", "install"}, "-manifest"},
		{[]string{"install", "--help"}, "-manifest"},
	} {
		var out, errOut bytes.Buffer
		ok := (&app{}).run(tc.args, &out, &errOut) == 0
		if !ok || !strings.Contains(out.String(), "usage") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: ok %v, no %q in %q", tc.args, ok, tc.want, out.String())
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("help wrote %v (%v)", entries, err)
	}
}
