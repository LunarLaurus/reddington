//go:build windows

package gate

import (
	"os/exec"
	"strconv"
)

// endWithChildren makes the end of the command's context end what the command started too. A compiler driver runs its passes
// as programs of their own: taskkill /T takes the whole tree, so a pass that never comes back does not go on and hold the
// output that Run waits for. WaitDelay still returns Run when something holds the output after that.
func endWithChildren(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		// The tree is read from the parent's process id, so it is taken before the parent itself is killed.
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run() //nolint:gosec // G204: a process id this package started
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = stopGrace
}
