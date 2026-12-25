package landing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Command is one program and its arguments. It is never run through a shell.
type Command []string

// ParseCommand splits a command line on white space. There is no quoting: a project's own tools take plain arguments.
func ParseCommand(line string) (Command, error) {
	if strings.ContainsAny(line, "\x00\r\n") {
		return nil, errors.New("landing: a command is one line of plain text")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil, errors.New("landing: a command may not be empty")
	}
	return Command(fields), nil
}

// ToolsProgram is the program that holds the tools a project's check runs (progress, function-list, public-check).
const ToolsProgram = "reddington-tools"

// isToolsProgram says whether a command's program is reddington-tools, with or without a directory and the .exe suffix.
func isToolsProgram(program string) bool {
	return strings.TrimSuffix(filepath.Base(program), ".exe") == ToolsProgram
}

// Label names the command in public text and in the ledger: the script it runs (its first argument that ends in .py), or
// else the program, in both cases without a directory. A tool of reddington-tools is named with its subcommand.
func (c Command) Label() string {
	for _, a := range c {
		if strings.HasSuffix(a, ".py") {
			return filepath.Base(a)
		}
	}
	if len(c) == 0 {
		return ""
	}
	if isToolsProgram(c[0]) && len(c) > 1 && !strings.HasPrefix(c[1], "-") {
		return ToolsProgram + " " + c[1]
	}
	return filepath.Base(c[0])
}

// resolveProgram finds the program of a command. reddington-tools is looked for first beside the running program, so that a
// landing installed with the tools finds them whatever PATH holds; any other program, and a path, is left as it is.
func resolveProgram(program string, executable func() (string, error), exists func(string) bool) string {
	if program != ToolsProgram {
		return program
	}
	self, err := executable()
	if err != nil {
		return program
	}
	for _, name := range []string{ToolsProgram, ToolsProgram + ".exe"} {
		if candidate := filepath.Join(filepath.Dir(self), name); exists(candidate) {
			return candidate
		}
	}
	return program
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// RedError says that a project tool ran and failed: the project's own check does not pass. Output is for the operator's log;
// it may hold paths and is never put in a pull request, a comment or the ledger.
type RedError struct {
	// Command is the Label of the tool that failed.
	Command string
	// Output is the tool's last output.
	Output string
}

func (e *RedError) Error() string { return "landing: the check is red: " + e.Command }

// ToolRunner runs a project's own tool in the working copy. code is the exit status; err is set only when the tool could not
// be run at all (not found, timed out, cancelled), which is not the same as red.
type ToolRunner interface {
	Run(ctx context.Context, dir string, cmd Command) (output string, code int, err error)
}

// maxToolOutput bounds the output kept from one tool.
const maxToolOutput = 64 << 10

// ExecRunner runs tools as child processes in a clean environment.
type ExecRunner struct {
	// Env is the whole environment of the child. Build it with CleanEnv: the forge token must not be in it.
	Env []string
	// Timeout bounds one tool. Zero means ten minutes.
	Timeout time.Duration
}

// Run implements ToolRunner.
func (e ExecRunner) Run(ctx context.Context, dir string, cmd Command) (string, int, error) {
	if len(cmd) == 0 {
		return "", 0, errors.New("landing: no command")
	}
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, resolveProgram(cmd[0], os.Executable, fileExists), cmd[1:]...) //nolint:gosec // G204: the operator names the project's tools
	c.Dir = dir
	c.Env = e.Env
	if c.Env == nil {
		c.Env = []string{} // never the whole environment of this process: it may hold the forge token
	}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	text := out.String()
	if len(text) > maxToolOutput {
		text = text[len(text)-maxToolOutput:]
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return text, 0, nil
	case errors.As(err, &exit) && ctx.Err() == nil:
		return text, exit.ExitCode(), nil
	case ctx.Err() != nil:
		return text, 0, fmt.Errorf("landing: %s: %w", cmd.Label(), ctx.Err())
	default:
		return text, 0, fmt.Errorf("landing: %s: %w", cmd.Label(), err)
	}
}

// CleanEnv builds a child environment from the names in allow that the lookup holds. A name that looks like a credential is
// left out even when it is allowed, so a tool never receives the forge token by accident.
func CleanEnv(lookup func(string) (string, bool), allow []string) []string {
	var env []string
	for _, name := range allow {
		upper := strings.ToUpper(name)
		if strings.Contains(upper, "TOKEN") || strings.Contains(upper, "SECRET") || strings.Contains(upper, "KEY") ||
			strings.Contains(upper, "PASSWORD") {
			continue
		}
		if v, ok := lookup(name); ok && v != "" {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// DefaultEnvNames are the variables a project tool or git may need to run on the usual systems.
var DefaultEnvNames = []string{"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "TEMP", "TMP", "TMPDIR", "LANG",
	"LC_ALL", "LC_CTYPE", "SSH_AUTH_SOCK", "PATHEXT", "COMSPEC", "APPDATA", "LOCALAPPDATA"}

var (
	matchedInstruction = regexp.MustCompile(`Write in STATUS\.md: (Matched functions: \d+, [\d,]+ bytes of at most [\d,]+ \([\d.]+ percent\))`)
	matchedInText      = regexp.MustCompile(`Matched functions:\s*\d+,\s*[\d,]+\s+bytes of(?: at most)?\s+[\d,]+(?:\s*\([\d.]+ percent\))?`)
	tableInstruction   = regexp.MustCompile(`the table under Count needs this line: (\|.*\|)\s*$`)
)

// ApplyStatusInstructions applies what the project's progress tool printed about STATUS.md: the text it says to write for the
// "Matched functions" line, and each table row it says is missing. The tool only checks the file; it prints these lines in
// the form `Write in STATUS.md: ...` and `the table under Count needs this line: ...`. A row replaces the line whose first
// cell is the same. An instruction with no line to change is an error, never a silent drop. Output that holds no such
// instruction changes nothing.
func ApplyStatusInstructions(text, output string) (string, bool, error) {
	changed := false
	for _, line := range strings.Split(output, "\n") {
		if m := matchedInstruction.FindStringSubmatch(line); m != nil {
			loc := matchedInText.FindStringIndex(text)
			if loc == nil {
				return text, changed, errors.New("landing: STATUS.md has no `Matched functions:` line to change")
			}
			next := text[:loc[0]] + m[1] + text[loc[1]:]
			changed = changed || next != text
			text = next
		}
		if m := tableInstruction.FindStringSubmatch(line); m != nil {
			next, ok := replaceRow(text, m[1])
			if !ok {
				return text, changed, fmt.Errorf("landing: STATUS.md has no table row that starts like %q", firstCell(m[1]))
			}
			changed = changed || next != text
			text = next
		}
	}
	return text, changed, nil
}

func firstCell(row string) string {
	cells := strings.Split(row, "|")
	if len(cells) < 2 {
		return ""
	}
	return strings.TrimSpace(cells[1])
}

func replaceRow(text, row string) (string, bool) {
	key := firstCell(row)
	if key == "" {
		return text, false
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "|") && firstCell(strings.TrimSpace(l)) == key {
			lines[i] = row
			return strings.Join(lines, "\n"), true
		}
	}
	return text, false
}

// maxStatusRounds bounds how often the progress tool is asked and its instruction applied.
const maxStatusRounds = 3

// ReconcileStatus makes STATUS.md agree with the headers by the project's own tool: it runs the progress check, applies the
// instruction the tool prints, and runs it again, until the tool is satisfied. A tool that stays red with nothing to apply,
// or that keeps asking, is a *RedError.
func ReconcileStatus(ctx context.Context, runner ToolRunner, dir, statusFile string, status Command) error {
	path := filepath.Join(dir, statusFile)
	var last string
	for round := 0; round < maxStatusRounds; round++ {
		out, code, err := runner.Run(ctx, dir, status)
		if err != nil {
			return err
		}
		if code == 0 {
			return nil
		}
		last = out
		raw, err := os.ReadFile(path) //nolint:gosec // G304: STATUS.md of the working copy this tool owns
		if err != nil {
			return fmt.Errorf("landing: %w", err)
		}
		next, changed, err := ApplyStatusInstructions(string(raw), out)
		if err != nil {
			return err
		}
		if !changed {
			break
		}
		if err := os.WriteFile(path, []byte(next), 0o644); err != nil { //nolint:gosec // G306: a tracked text file
			return fmt.Errorf("landing: %w", err)
		}
	}
	return &RedError{Command: status.Label(), Output: last}
}
