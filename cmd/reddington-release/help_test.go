package main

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
		{[]string{"help"}, "keygen"},
		{[]string{"--help"}, "keygen"},
		{[]string{"-h"}, "keygen"},
		{[]string{"help", "keygen"}, "-private-key"},
		{[]string{"keygen", "--help"}, "-private-key"},
		{[]string{"help", "sign"}, "-draft"},
		{[]string{"sign", "--help"}, "-draft"},
		{[]string{"help", "verify"}, "-file"},
		{[]string{"verify", "--help"}, "-file"},
		{[]string{"help", "root-sign"}, "-root-key"},
		{[]string{"root-sign", "--help"}, "-root-key"},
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
