package x86gate

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestHelpNeverActsAndNamesTheFlags asks for help in every spelling, for every command, in an empty folder.
func TestHelpNeverActsAndNamesTheFlags(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	ask := func(args ...string) string {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut, nil); code != 0 || errOut.Len() != 0 {
			t.Errorf("%v: code %d, stderr %q", args, code, errOut.String())
		}
		return out.String()
	}
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}} {
		out := ask(args...)
		for _, want := range []string{"usage: reddington-x86gate --target", "-compiler-dir", "regress"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: no %q in %q", args, want, out)
			}
		}
	}
	for name := range commandHelp() {
		for _, args := range [][]string{{name, "--help"}, {"help", name}, {name, "-h"}, {name, "--out", "x", "--help"}} {
			out := ask(args...)
			if !strings.HasPrefix(out, "usage: reddington-x86gate "+name+" ") || !strings.Contains(out, "\nFlags") ||
				!strings.Contains(out, "\n  -") {
				t.Errorf("%v: %q", args, out)
			}
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("help wrote %v (%v)", entries, err)
	}
}

// TestEveryCommandHasHelp keeps the help in step with the dispatch in main.go.
func TestEveryCommandHasHelp(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	commands := commandHelp()
	found := 0
	for _, line := range strings.Split(string(source), "\n") {
		name, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "\t\tcase \"")
		if !ok {
			continue
		}
		name = strings.TrimSuffix(name, "\":")
		found++
		if _, ok := commands[name]; !ok {
			t.Errorf("no help for %s", name)
		}
	}
	if found < 17 || found != len(commands) {
		t.Errorf("%d commands in main.go, %d help texts", found, len(commands))
	}
}
