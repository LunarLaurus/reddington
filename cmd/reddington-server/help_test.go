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
		{[]string{"help"}, "-listen"},
		{[]string{"--help"}, "-listen"},
		{[]string{"-h"}, "-listen"},
		{[]string{"help", "approve"}, "-state-dir"},
		{[]string{"approve", "--help"}, "-state-dir"},
		{[]string{"help", "deny"}, "-config"},
		{[]string{"deny", "--help"}, "-config"},
		{[]string{"help", "connections"}, "-config"},
		{[]string{"connections", "--help"}, "-config"},
		{[]string{"help", "contributors"}, "-config"},
		{[]string{"contributors", "--help"}, "-config"},
		{[]string{"help", "revoke"}, "-config"},
		{[]string{"revoke", "--help"}, "-config"},
	} {
		var out bytes.Buffer
		ok := true
		out.WriteString(runMain(t, tc.args))
		if !ok || !strings.Contains(out.String(), "usage") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: ok %v, no %q in %q", tc.args, ok, tc.want, out.String())
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("help wrote %v (%v)", entries, err)
	}
}

// runMain runs main with args and returns what it printed.
func runMain(t *testing.T, args []string) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	oldArgs, oldOut := os.Args, os.Stdout
	defer func() { os.Args, os.Stdout = oldArgs, oldOut }()
	os.Args, os.Stdout = append([]string{"program"}, args...), file
	main()
	printed, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(printed)
}
