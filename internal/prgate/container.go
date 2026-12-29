package prgate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"reddington/internal/adapters/x86/gate"
)

// Gater compiles and gates the listed functions of one tree.
type Gater interface {
	Gate(ctx context.Context, tree Tree, list []gate.Function, symbols []byte) ([]Row, error)
}

// Container gates in a container that has no network, a read-only root and no variable of the verifier's environment.
// What it sees is the tree, the function list, the compiler and the target, all read-only; its answer is its standard
// output. The token stays in the verifier's memory and is never part of what starts the container.
type Container struct {
	// Engine is the container program, "docker" or "podman".
	Engine string
	// Image holds the gate and, for a Windows compiler, Wine.
	Image string
	// Command is the gate program inside the image.
	Command string
	// CompilerDir and Target are the operator's copies on this host.
	CompilerDir, Target string
	// GateArgs are the project's gate switches, from GateArgs.
	GateArgs []string
	// Runner is "native" or "wine".
	Runner string
	// WorkDir holds one directory per run.
	WorkDir string
	Memory  string
	CPUs    string
	User    string
	Jobs    int
	// Timeout bounds one run.
	Timeout time.Duration
	// Exec runs the container program. Nil runs it as a child process with a short environment.
	Exec func(ctx context.Context, name string, args []string, stdout io.Writer) error
}

// ErrGateTimeout says that a gate run passed Container.Timeout.
var ErrGateTimeout = errors.New("prgate: the gate run passed its time limit")

// maxReport bounds the gate's answer.
const maxReport = 16 << 20

// script prepares Wine's directory, when the image carries one, and becomes the gate. The gate and its switches are its
// positional arguments, so none of them is read by the shell.
const script = `if [ -f /opt/wineprefix-seed/system.reg ]; then cp -r /opt/wineprefix-seed "$WINEPREFIX"; fi; exec "$@"`

// placeholderFlags are the switches of a verify_command whose values are the verifier's own data.
var placeholderFlags = []string{"--target", "--function", "--functions", "--functions-sha256", "--compiler-dir", "--symbols",
	"--symbols-sha256", "--runner"}

// forbiddenFlags would let a config name a file or a program of the host, or write one.
var forbiddenFlags = []string{"--compiler-program", "--functions-file", "--flags-file", "--csv", "--fails-csv", "--inline-csv", "--json",
	"--jobs", "--symbols-file", "--import-lib", "--expect-moved"}

// GateArgs takes the project's gate switches from its verify_command: every switch but those whose value the verifier
// supplies itself.
func GateArgs(verifyCommand string) ([]string, error) {
	fields := strings.Fields(verifyCommand)
	if len(fields) < 2 {
		return nil, errors.New("prgate: the config's verify_command names no gate switches")
	}
	var out []string
	for i := 1; i < len(fields); i++ {
		name, _, inline := strings.Cut(fields[i], "=")
		if strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "--") {
			name = "-" + name
		}
		switch {
		case slices.Contains(placeholderFlags, name):
			if !inline {
				i++
			}
		case slices.Contains(forbiddenFlags, name):
			return nil, fmt.Errorf("prgate: the verifier does not take %s from a verify_command", name)
		case strings.ContainsAny(fields[i], "{}"):
			return nil, fmt.Errorf("prgate: unknown placeholder in %q", fields[i])
		default:
			out = append(out, fields[i])
		}
	}
	return out, nil
}

// Args is the command line that gates the job directory dir. It is separate from Gate so that a test can hold every
// switch of the isolation to it.
func (c Container) Args(name, dir string, symbols bool) []string {
	// --init reaps what Wine leaves behind. Without it the dead processes of each compile count against the process
	// limit until no compiler can start.
	args := []string{"run", "--rm", "--init", "--name", name,
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "1024",
		"--memory", c.Memory, "--memory-swap", c.Memory,
		"--cpus", c.CPUs, "--cpu-shares", "2",
		"--user", c.User,
		"--tmpfs", "/tmp:rw,exec,nosuid,size=2g,mode=1777",
		"--env", "HOME=/tmp",
		"--env", "TMPDIR=/tmp",
		"--env", "WINEPREFIX=/tmp/wineprefix",
		"--env", "WINEDEBUG=-all",
		"--env", "WINEDLLOVERRIDES=mscoree,mshtml=",
		"--volume", filepath.Join(dir, "tree") + ":/job/tree:ro",
		"--volume", filepath.Join(dir, "lists") + ":/job/lists:ro",
		"--volume", c.CompilerDir + ":/job/compiler:ro",
		"--volume", c.Target + ":/job/target:ro",
		"--workdir", "/job/tree",
		"--entrypoint", "sh",
		c.Image,
		"-c", script, "sh",
		c.Command, "regress",
		"--target", "/job/target",
		"--functions", "/job/lists/functions.toml",
		"--compiler-dir", "/job/compiler",
		"--runner", c.Runner,
		"--jobs", strconv.Itoa(max(1, c.Jobs)),
		"--json"}
	if symbols {
		args = append(args, "--symbols", "/job/lists/symbols.toml")
	}
	return append(args, c.GateArgs...)
}

// Gate implements Gater.
func (c Container) Gate(ctx context.Context, tree Tree, list []gate.Function, symbols []byte) ([]Row, error) {
	if len(list) == 0 {
		return nil, nil
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	name := "reddington-verify-" + hex.EncodeToString(id[:])
	work, err := filepath.Abs(c.WorkDir)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(work, name)
	defer func() { _ = os.RemoveAll(dir) }()
	if err := writeJob(dir, tree, list, symbols); err != nil {
		return nil, err
	}

	caller := ctx
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	run := c.Exec
	if run == nil {
		run = runEngine
	}
	out := &capped{max: maxReport}
	runErr := run(ctx, c.Engine, c.Args(name, dir, symbols != nil), out)
	if ctx.Err() != nil {
		// Stopping the client does not stop the container.
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = run(stop, c.Engine, []string{"kill", name}, io.Discard)
		// The run's own limit, and not the caller stopping the verifier.
		if caller.Err() == nil {
			return nil, ErrGateTimeout
		}
		return nil, fmt.Errorf("prgate: the gate run did not finish: %w", ctx.Err())
	}
	// The gate exits with a status above zero for any function that is not SAME, so the report decides.
	var report struct {
		Functions []Row `json:"functions"`
	}
	if err := json.Unmarshal([]byte(out.b.String()), &report); err != nil {
		return nil, fmt.Errorf("prgate: the gate gave no report (container: %v)", runErr)
	}
	return report.Functions, nil
}

// writeJob writes the tree and the list under dir, readable by the container's user. Every path is checked again here.
func writeJob(dir string, tree Tree, list []gate.Function, symbols []byte) error {
	write := func(name string, data []byte) error {
		local := filepath.FromSlash(name)
		if !filepath.IsLocal(local) {
			return errors.New("prgate: a path would leave the job directory")
		}
		full := filepath.Join(dir, local)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { //nolint:gosec // G301: the container's user reads it
			return err
		}
		return os.WriteFile(full, data, 0o644) //nolint:gosec // G306: the container's user reads it
	}
	for name, data := range tree {
		if err := write("tree/"+name, data); err != nil {
			return err
		}
	}
	if err := write("lists/functions.toml", listText(list)); err != nil {
		return err
	}
	if symbols != nil {
		return write("lists/symbols.toml", symbols)
	}
	return nil
}

// listText renders a function list the gate reads.
func listText(list []gate.Function) []byte {
	var b strings.Builder
	for _, f := range list {
		fmt.Fprintf(&b, "[[function]]\nname = %q\nsource = %q\naddress = %q\n", f.Name, f.Source, f.AddressText)
		if f.Size > 0 {
			fmt.Fprintf(&b, "size = %d\n", f.Size)
		} else {
			fmt.Fprintf(&b, "gap = %d\n", f.Gap)
		}
		if f.Flags != "" {
			fmt.Fprintf(&b, "flags = %q\n", f.Flags)
		}
		if f.Symbol != "" {
			fmt.Fprintf(&b, "symbol = %q\n", f.Symbol)
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// engineEnvironment is all the container program is given.
var engineEnvironment = []string{"PATH", "HOME", "DOCKER_HOST", "XDG_RUNTIME_DIR", "SystemRoot", "USERPROFILE"}

// environment keeps the variables of engineEnvironment that lookup knows.
func environment(lookup func(string) (string, bool)) []string {
	env := []string{}
	for _, name := range engineEnvironment {
		if v, ok := lookup(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

func runEngine(ctx context.Context, name string, args []string, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the operator's container program; no shell is involved
	cmd.Env = environment(os.LookupEnv)
	cmd.Stdout = stdout
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// capped keeps at most max bytes of a child's output and fails the write that would pass it.
type capped struct {
	b   strings.Builder
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > c.max {
		return 0, errors.New("prgate: the gate's output is too large")
	}
	return c.b.Write(p)
}
