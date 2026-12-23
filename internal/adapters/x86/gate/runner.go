package gate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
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
	err := cmd.Run()
	return out.Bytes(), err
}

// buildCommand returns the program and arguments for one compile. mode is "native" or "wine"; wine prefixes the program
// and writes every path the Windows compiler sees in Windows form.
func buildCommand(f compilerFamily, mode, dir, obj, src string, flags, incs []string) (string, []string, error) {
	switch mode {
	case "", "native":
		dir, obj, src = filepath.ToSlash(dir), filepath.ToSlash(obj), filepath.ToSlash(src)
		slash := make([]string, len(incs))
		for i, inc := range incs {
			slash[i] = filepath.ToSlash(inc)
		}
		return f.Executable(dir, "/"), f.Args(dir, obj, src, "/", flags, slash), nil
	case "wine":
		dir, obj, src = WinePath(dir), WinePath(obj), WinePath(src)
		windows := make([]string, len(incs))
		for i, inc := range incs {
			windows[i] = WinePath(inc)
		}
		return "wine", append([]string{f.Executable(dir, `\`)}, f.Args(dir, obj, src, `\`, flags, windows)...), nil
	}
	return "", nil, fmt.Errorf("runner %q is not native or wine", mode)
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
