package mcp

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
		{[]string{"help"}, "-server"},
		{[]string{"--help"}, "-server"},
		{[]string{"-h"}, "-server"},
		{[]string{"help", "connect"}, "-server"},
		{[]string{"connect", "--help"}, "-server"},
	} {
		var out bytes.Buffer
		ok := Main(tc.args, nil, &out, &out) == 0
		if !ok || !strings.Contains(out.String(), "usage") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: ok %v, no %q in %q", tc.args, ok, tc.want, out.String())
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("help wrote %v (%v)", entries, err)
	}
}
