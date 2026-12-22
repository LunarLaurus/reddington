package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

const (
	// defaultRunTimeout is how long ExecRunner lets a command run when Timeout is zero.
	defaultRunTimeout = 5 * time.Minute
	// defaultMaxOutput is how many bytes of output ExecRunner keeps when MaxOutput is zero.
	defaultMaxOutput = 64 << 10
	// killGrace is how long the runner waits for the output pipes to close after it has killed the child.
	killGrace = 2 * time.Second
	// truncatedNote ends the output when the cap cut it.
	truncatedNote = "\n[output truncated]\n"
)

// ExecRunner is the production CommandRunner. It starts the program directly with os/exec, with no shell, so no argument is
// ever interpreted. The child runs in the given directory, is killed when the timeout or the context ends, and its
// combined output is cut to a cap while the rest is still read, so a chatty child can neither block nor fill memory.
// The child inherits the worker's environment.
type ExecRunner struct {
	// Timeout bounds one run. Zero means five minutes.
	Timeout time.Duration
	// MaxOutput is how many bytes of combined output to keep. Zero means 64 KiB.
	MaxOutput int
}

func (r ExecRunner) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return defaultRunTimeout
}

func (r ExecRunner) maxOutput() int {
	if r.MaxOutput > 0 {
		return r.MaxOutput
	}
	return defaultMaxOutput
}

// Run implements CommandRunner. A non-zero exit code is returned as the code with a nil error; a command that cannot be
// started, a missing directory, a timeout and a cancelled context are errors.
func (r ExecRunner) Run(ctx context.Context, dir string, argv []string) (int, string, error) {
	if len(argv) == 0 {
		return 0, "", errors.New("worker: no command to run")
	}
	if dir == "" {
		return 0, "", errors.New("worker: no directory to run the command in")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return 0, "", fmt.Errorf("worker: run directory %q is not usable: %v", dir, err)
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()

	out := &cappedBuffer{limit: r.maxOutput()}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: the pinned gate command, expanded by the worker; no shell is involved
	cmd.Dir = dir
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = killGrace
	err := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, out.String(), fmt.Errorf("worker: command %q stopped: %w", argv[0], ctxErr)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), out.String(), nil
	}
	if err != nil {
		return 0, out.String(), fmt.Errorf("worker: run %q: %w", argv[0], err)
	}
	return 0, out.String(), nil
}

// cappedBuffer keeps the first limit bytes written to it and drops the rest, so the child never blocks on a full pipe.
type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if room > len(p) {
		room = len(p)
	}
	if room > 0 {
		c.buf.Write(p[:room])
	}
	if room < len(p) {
		c.truncated = true
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	if c.truncated {
		return c.buf.String() + truncatedNote
	}
	return c.buf.String()
}
