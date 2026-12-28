package worker

import (
	"bytes"
	"context"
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
		{[]string{"help"}, "-target"},
		{[]string{"--help"}, "-target"},
		{[]string{"-h"}, "-target"},
		{[]string{"help", "connect"}, "-label"},
		{[]string{"connect", "--help"}, "-label"},
		{[]string{"help", "preflight"}, "-project-id"},
		{[]string{"preflight", "--help"}, "-project-id"},
		{[]string{"help", "keygen"}, "-seed-file"},
		{[]string{"keygen", "--help"}, "-seed-file"},
		{[]string{"help", "manifest"}, "-config"},
		{[]string{"manifest", "--help"}, "-config"},
	} {
		var out, errOut bytes.Buffer
		ok := (&app{}).Run(context.Background(), tc.args, &out, &errOut) == nil
		if !ok || !strings.Contains(out.String(), "usage") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: ok %v, no %q in %q", tc.args, ok, tc.want, out.String())
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("help wrote %v (%v)", entries, err)
	}
}
