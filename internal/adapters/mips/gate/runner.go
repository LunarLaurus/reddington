package gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Runner runs a compiler command. Production uses ExecRunner; tests inject a stub that writes a fixed object.
type Runner interface {
	// RunIn executes name with args in dir, without a shell, with env ("NAME=value" entries) added to the inherited
	// environment, and returns the combined standard output and error.
	RunIn(ctx context.Context, dir, name string, args, env []string) ([]byte, error)
}

// ExecRunner runs commands with os/exec. No shell is involved, so no argument is ever interpreted by one.
type ExecRunner struct{}

// finished is the result of a compile that ran: Run's error, except that exec.ErrWaitDelay is none. Run returns it only
// when the program exited with a success status and was not stopped, but something it started still held the output
// after stopGrace. In the #373 regress under wine, on a loaded host, 23 of 6,953 compiles ended so; master, which set
// no WaitDelay, gave 22 of them SAME and one DIFFERENT. The gate then reads the object as for any compile, so a missing
// object still fails. Each such compile is counted, for HeldOutputs.
func finished(err error) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		heldOutputs.Add(1)
		return nil
	}
	return err
}

// heldOutputs counts the compiles finished let through since the program started.
var heldOutputs atomic.Int64

// HeldOutputs is the number of compiles that exited with a success status while something they started still held
// their output past stopGrace, and that were counted as run. A command reports it so that the event is not silent.
func HeldOutputs() int64 { return heldOutputs.Load() }

// stopGrace is how long a stopped command may keep its output open.
const stopGrace = 2 * time.Second

// RunIn implements Runner. An empty dir is the current directory.
func (ExecRunner) RunIn(ctx context.Context, dir, name string, args, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the pinned compiler, allowed switches, no shell
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	endWithChildren(cmd)
	err := finished(cmd.Run())
	return out.Bytes(), err
}

// WinePath converts a path to the form a Windows program under Wine expects. An absolute Unix path becomes Z:\...
// (Wine maps the Unix root to drive Z:), a Windows drive path keeps its drive, and every separator becomes a backslash.
// A relative path is only given backslashes. Wine's own mapping is not run here, so this is a plain string conversion.
func WinePath(p string) string {
	p = filepath.ToSlash(p)
	if strings.HasPrefix(p, "/") {
		p = "Z:" + p
	}
	return strings.ReplaceAll(p, "/", `\`)
}
