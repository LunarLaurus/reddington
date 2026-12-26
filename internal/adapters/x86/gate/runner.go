package gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Runner runs a compiler command. Production uses ExecRunner; tests inject a stub that writes a fixed object.
type Runner interface {
	// Run executes name with args, without a shell, and returns the combined standard output and error.
	Run(ctx context.Context, name string, args []string) ([]byte, error)
}

// ExecRunner runs commands with os/exec. No shell is involved, so no argument is ever interpreted by one.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the program is the pinned compiler, the switches passed the allow list, and no shell is involved
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	endWithChildren(cmd)
	err := finished(cmd.Run())
	return out.Bytes(), err
}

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

// EnvRunner is a Runner that can also add variables to the compiler's environment, which a recompiled compiler needs to
// find its toolset. ExecRunner is one.
type EnvRunner interface {
	Runner
	// RunEnv is Run with env ("NAME=value" entries) added to the inherited environment.
	RunEnv(ctx context.Context, name string, args, env []string) ([]byte, error)
}

// RunEnv implements EnvRunner.
func (r ExecRunner) RunEnv(ctx context.Context, name string, args, env []string) ([]byte, error) {
	return r.RunIn(ctx, "", name, args, env)
}

// DirRunner is a Runner that can also run the compiler in a directory of its own, which is how compiles that run at once
// are kept from sharing temporary files. ExecRunner is one.
type DirRunner interface {
	EnvRunner
	// RunIn is RunEnv with dir as the working directory; an empty dir is the current directory. A relative name is
	// resolved against dir, so the caller gives an absolute one.
	RunIn(ctx context.Context, dir, name string, args, env []string) ([]byte, error)
}

// RunIn implements DirRunner.
func (ExecRunner) RunIn(ctx context.Context, dir, name string, args, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: as Run; env holds only the compiler directory and the temporary directory
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	endWithChildren(cmd)
	err := finished(cmd.Run())
	return out.Bytes(), err
}

// runCommand runs one compile. A DirRunner gets the whole of it: the working directory and the environment, the program's
// own variables (env) and the compile's temporary directory (tmp). Another runner gets env alone, through RunEnv when it is
// not empty.
func runCommand(ctx context.Context, run Runner, iso isolation, name string, args, env []string) ([]byte, error) {
	if dr, ok := run.(DirRunner); ok {
		return dr.RunIn(ctx, iso.workDir, name, args, append(append([]string{}, env...), iso.tmpEnv...))
	}
	if len(env) == 0 {
		return run.Run(ctx, name, args)
	}
	er, ok := run.(EnvRunner)
	if !ok {
		return nil, fmt.Errorf("the compiler program needs %s set, and this runner cannot set variables", strings.Join(env, " "))
	}
	return er.RunEnv(ctx, name, args, env)
}

// buildCommand returns the program, arguments and added environment for one compile. mode is "native" or "wine"; wine
// prefixes the program and writes every path the Windows compiler sees in Windows form. A recompiled program is given
// "C:" for the compiler directory, which it maps there, and the variables its family names.
func buildCommand(f compilerFamily, prog program, mode, dir, obj, src string, flags, incs []string) (string, []string,
	[]string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", nil, nil, fmt.Errorf("compiler directory %s: %w", dir, err)
	}
	switch mode {
	case "", "native":
		dir, obj, src = filepath.ToSlash(dir), filepath.ToSlash(obj), filepath.ToSlash(src)
		slash := make([]string, len(incs))
		for i, inc := range incs {
			slash[i] = filepath.ToSlash(inc)
		}
		if prog.Recompiled {
			return filepath.ToSlash(prog.Path), f.Args("C:", obj, src, "/", flags, slash), f.RecompiledEnv(filepath.ToSlash(abs)), nil
		}
		return filepath.ToSlash(prog.Path), f.Args(dir, obj, src, "/", flags, slash), nil, nil
	case "wine":
		dir, obj, src = WinePath(dir), WinePath(obj), WinePath(src)
		windows := make([]string, len(incs))
		for i, inc := range incs {
			windows[i] = WinePath(inc)
		}
		var env []string
		if prog.Recompiled {
			dir, env = "C:", f.RecompiledEnv(WinePath(abs))
		}
		return "wine", append([]string{WinePath(prog.Path)}, f.Args(dir, obj, src, `\`, flags, windows)...), env, nil
	}
	return "", nil, nil, fmt.Errorf("runner %q is not native or wine", mode)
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
