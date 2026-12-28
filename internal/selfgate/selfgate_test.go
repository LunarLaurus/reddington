package selfgate

import (
	"context"
	"slices"
	"testing"
)

func TestCommandRunsTheOwnBinaryOnlyForTheBareGateName(t *testing.T) {
	defer Use("")
	Use("/opt/reddington")
	for _, name := range []string{Name, Name + ".exe"} {
		cmd := Command(context.Background(), name, "--target", "a")
		if cmd.Path != "/opt/reddington" || !slices.Equal(cmd.Args, []string{Name, "--target", "a"}) {
			t.Errorf("%s: path %q args %q", name, cmd.Path, cmd.Args)
		}
	}
	for _, name := range []string{"/usr/local/bin/" + Name, "./" + Name, "reddington-worker", "make"} {
		if cmd := Command(context.Background(), name); cmd.Path == "/opt/reddington" || cmd.Args[0] != name {
			t.Errorf("%s: path %q args %q", name, cmd.Path, cmd.Args)
		}
	}
	Use("")
	if cmd := Command(context.Background(), Name); cmd.Path == "/opt/reddington" || cmd.Args[0] != Name {
		t.Errorf("without Use: path %q args %q", cmd.Path, cmd.Args)
	}
}
