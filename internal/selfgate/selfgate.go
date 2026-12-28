// Package selfgate keeps a program that holds the x86 gate from running another, possibly older, copy of it. A
// project's verify command names the gate as reddington-x86gate, which would otherwise be whatever file of that name is
// on PATH.
package selfgate

import (
	"context"
	"os/exec"
)

// Name is the gate's name in a verify command.
const Name = "reddington-x86gate"

// own is the running binary, when it holds the gate.
var own string

// Use says that the binary at path holds the gate and runs as the gate when it is started under Name. An empty path
// goes back to the search of PATH.
func Use(path string) { own = path }

// Path is what Use was given.
func Path() string { return own }

// Command is exec.CommandContext, except that the bare name of the gate runs the binary given to Use under that name.
// A name with a folder in it is run as written, so a project can still pin another gate by its path.
func Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	if own == "" || (name != Name && name != Name+".exe") {
		return exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the caller's pinned command, no shell
	}
	cmd := exec.CommandContext(ctx, own, args...) //nolint:gosec // G204: the running binary
	cmd.Args[0] = Name
	return cmd
}
