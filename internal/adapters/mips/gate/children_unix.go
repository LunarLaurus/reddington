//go:build !windows

package gate

import (
	"os/exec"
	"syscall"
)

// endWithChildren makes the end of the command's context end what the command started too. A compiler driver runs its passes
// as programs of their own: a pass that never comes back would otherwise go on, and hold the output that Run waits for.
func endWithChildren(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = stopGrace
}
