package tools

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
		{[]string{"help"}, "--update-from"},
		{[]string{"--help"}, "--update-from"},
		{[]string{"-h"}, "--update-from"},
		{[]string{"help", "function-list"}, "-write"},
		{[]string{"function-list", "--help"}, "-write"},
		{[]string{"help", "progress"}, "-ghidra"},
		{[]string{"progress", "--help"}, "-ghidra"},
		{[]string{"help", "public-check"}, "-staged"},
		{[]string{"public-check", "--help"}, "-staged"},
		{[]string{"help", "publish-pages"}, "-push"},
		{[]string{"publish-pages", "--help"}, "-push"},
		{[]string{"help", "refresh"}, "--check"},
		{[]string{"refresh", "--help"}, "--check"},
	} {
		var out, errOut bytes.Buffer
		ok := run(tc.args, &out, &errOut) == 0
		if !ok || !strings.Contains(out.String(), "usage") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: ok %v, no %q in %q", tc.args, ok, tc.want, out.String())
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("help wrote %v (%v)", entries, err)
	}
}
