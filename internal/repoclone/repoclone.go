// Package repoclone is the coordinator's own clone of one project's repository. It is a bare repository kept under the state
// directory, fetched from the project's public URL with no credential, and read with `git cat-file blob <commit>:<path>`. Git runs
// through exec.Command with an argument list and never through a shell; every commit id and path is validated before it is
// used, and git gets a clean environment with no prompt, no user configuration and a short list of allowed transports.
package repoclone

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultTimeout bounds one git command when Options.Timeout is zero.
const DefaultTimeout = 5 * time.Minute

// MaxBlobBytes is the most a single file read from a commit may hold. The lists a project commits are far smaller.
const MaxBlobBytes = 32 << 20

// ErrNotFound is returned by Show when the commit holds no file at the path.
var ErrNotFound = errors.New("repoclone: no such file at that commit")

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/_.-]{0,100}$`)
	pathPattern   = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._/-]*$`)
)

// ValidCommit reports whether s is a full lower-case SHA-1 commit id (40 hex digits).
func ValidCommit(s string) bool { return commitPattern.MatchString(s) }

// ValidPath reports whether p is a clean repository-relative path with forward slashes: no leading slash or hyphen, no empty,
// dot or dot-dot segment, no colon and no trailing slash.
func ValidPath(p string) bool {
	if len(p) > 512 || !pathPattern.MatchString(p) || strings.HasSuffix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validBranch(name string) bool {
	return branchPattern.MatchString(name) && !strings.Contains(name, "..") && !strings.HasSuffix(name, ".lock") &&
		!strings.HasSuffix(name, "/") && !strings.Contains(name, "//")
}

// Options tune a clone.
type Options struct {
	// AllowLocal lets the remote be a file path or a file:// URL. Production remotes are public URLs; only tests set this.
	AllowLocal bool
	// AllowHTTP lets the remote be a plain http URL. Without it only https is allowed, and git is told to refuse a
	// redirect from https to http too. Whoever sits on the path of a plain http fetch can change what the coordinator
	// reads, so the server sets this only when it runs with allow_http.
	AllowHTTP bool
	// Timeout bounds one git command. Zero means DefaultTimeout.
	Timeout time.Duration
}

// Clone is a bare repository that mirrors the branches of one remote under refs/remotes/origin/.
type Clone struct {
	dir     string
	remote  string
	timeout time.Duration
	env     []string
}

// passthrough names the variables a git child needs from the coordinator's environment: where to find programs, where to
// put temporary files, the proxy and certificate settings of the network it runs on.
var passthrough = []string{"PATH", "SYSTEMROOT", "SystemRoot", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
	"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO"}

// Open prepares the clone in dir for remote. It creates the bare repository when dir holds none and does not touch the
// network. The remote must be an https URL without credentials (http only with Options.AllowHTTP, a path only with
// Options.AllowLocal).
func Open(ctx context.Context, dir, remote string, opts Options) (*Clone, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("repoclone: a directory is required")
	}
	protocols, err := checkRemote(remote, opts.AllowLocal, opts.AllowHTTP)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	c := &Clone{dir: dir, remote: remote, timeout: timeout}
	c.env = []string{"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_ASKPASS=",
		"GCM_INTERACTIVE=never", "LC_ALL=C", "GIT_ALLOW_PROTOCOL=" + protocols}
	for _, name := range passthrough {
		if v, ok := os.LookupEnv(name); ok {
			c.env = append(c.env, name+"="+v)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("repoclone: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
			return nil, fmt.Errorf("repoclone: %w", err)
		}
		if _, err := c.git(ctx, nil, "init", "--quiet", "--bare", "--", dir); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// checkRemote validates the remote and returns the value of GIT_ALLOW_PROTOCOL that suits it: "https" (so that git also
// refuses a redirect to http), "https:http" when allowHTTP is set, or "file".
func checkRemote(remote string, allowLocal, allowHTTP bool) (string, error) {
	if strings.TrimSpace(remote) == "" || strings.HasPrefix(remote, "-") ||
		strings.ContainsFunc(remote, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", errors.New("repoclone: the remote is not a usable URL")
	}
	if u, err := url.Parse(remote); err == nil && u.Scheme != "" && len(u.Scheme) > 1 {
		if u.User != nil {
			return "", errors.New("repoclone: the remote may not carry credentials")
		}
		switch u.Scheme {
		case "https", "http":
			if u.Host == "" {
				return "", errors.New("repoclone: the remote has no host")
			}
			if u.Scheme == "http" && !allowHTTP {
				return "", errors.New(`repoclone: the remote scheme "http" is not allowed unless the server runs with allow_http`)
			}
			if allowHTTP {
				return "https:http", nil
			}
			return "https", nil
		case "file":
			if allowLocal {
				return "file", nil
			}
		}
		return "", fmt.Errorf("repoclone: the remote scheme %q is not allowed", u.Scheme)
	}
	if !allowLocal {
		return "", errors.New("repoclone: the remote must be an https URL")
	}
	return "file", nil
}

// Dir is the bare repository's directory.
func (c *Clone) Dir() string { return c.dir }

// limitWriter keeps at most max bytes and fails the write that would pass it.
type limitWriter struct {
	buf bytes.Buffer
	max int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		return 0, errors.New("output is larger than the limit")
	}
	return w.buf.Write(p)
}

// git runs one git command against the clone. A non-zero exit is an *exec.ExitError wrapped in the returned error.
func (c *Clone) git(ctx context.Context, out *limitWriter, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	full := append([]string{"--git-dir=" + c.dir}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // G204: fixed git verbs; every id, path and name is validated before use
	cmd.Env = c.env
	if out == nil {
		out = &limitWriter{max: 1 << 20}
	}
	var stderr limitWriter
	stderr.max = 1 << 16
	cmd.Stdout, cmd.Stderr = out, &stderr
	if err := cmd.Run(); err != nil {
		verb := "command"
		if len(args) > 0 {
			verb = args[0]
		}
		return nil, fmt.Errorf("repoclone: git %s: %w: %s", verb, err, strings.TrimSpace(stderr.buf.String()))
	}
	return out.buf.Bytes(), nil
}

// exitCode returns the exit status of a failed git command, or -1 when the failure was not an exit status.
func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// Fetch brings every branch of the remote into refs/remotes/origin/, dropping the ones the remote no longer has.
func (c *Clone) Fetch(ctx context.Context) error {
	_, err := c.git(ctx, nil, "fetch", "--quiet", "--no-tags", "--prune", "--", c.remote, "+refs/heads/*:refs/remotes/origin/*")
	return err
}

// DefaultBranch asks the remote which branch its HEAD names.
func (c *Clone) DefaultBranch(ctx context.Context) (string, error) {
	out, err := c.git(ctx, nil, "ls-remote", "--symref", "--", c.remote, "HEAD")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		ref, ok := strings.CutPrefix(line, "ref: refs/heads/")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(ref, "\t")
		if !validBranch(name) {
			return "", errors.New("repoclone: the remote's default branch has an unusable name")
		}
		return name, nil
	}
	return "", errors.New("repoclone: the remote names no default branch")
}

// HasCommit reports whether the clone holds the commit.
func (c *Clone) HasCommit(ctx context.Context, commit string) (bool, error) {
	if !ValidCommit(commit) {
		return false, fmt.Errorf("repoclone: %q is not a 40-digit commit id", commit)
	}
	_, err := c.git(ctx, nil, "rev-parse", "--verify", "--quiet", commit+"^{commit}")
	if err == nil {
		return true, nil
	}
	if exitCode(err) == 1 {
		return false, nil
	}
	return false, err
}

// IsAncestor reports whether ancestor is reachable from descendant (a commit is its own ancestor). Exit status 1 of git means
// "no"; any other failure, such as a commit the clone does not hold, is an error and never a "no".
func (c *Clone) IsAncestor(ctx context.Context, ancestor, descendant string) (bool, error) {
	if !ValidCommit(ancestor) || !ValidCommit(descendant) {
		return false, errors.New("repoclone: a commit id must be 40 hex digits")
	}
	_, err := c.git(ctx, nil, "merge-base", "--is-ancestor", ancestor, descendant)
	if err == nil {
		return true, nil
	}
	if exitCode(err) == 1 {
		return false, nil
	}
	return false, err
}

// OnBranch reports whether the commit is reachable from the remote's branch as last fetched.
func (c *Clone) OnBranch(ctx context.Context, commit, branch string) (bool, error) {
	if !ValidCommit(commit) || !validBranch(branch) {
		return false, errors.New("repoclone: a commit id must be 40 hex digits and the branch name valid")
	}
	_, err := c.git(ctx, nil, "merge-base", "--is-ancestor", commit, "refs/remotes/origin/"+branch)
	if err == nil {
		return true, nil
	}
	if exitCode(err) == 1 {
		return false, nil
	}
	return false, err
}

// Show returns the bytes of the file at path in the commit, read with `git cat-file blob <commit>:<path>`. A path the commit
// does not hold, or one that is a directory, gives ErrNotFound. A commit the clone does not hold is an error and never
// ErrNotFound: git exits 128 for that case and for a missing path alike, so the commit is checked first. A file over
// MaxBlobBytes is an error.
func (c *Clone) Show(ctx context.Context, commit, path string) ([]byte, error) {
	if !ValidCommit(commit) {
		return nil, fmt.Errorf("repoclone: %q is not a 40-digit commit id", commit)
	}
	if !ValidPath(path) {
		return nil, fmt.Errorf("repoclone: %q is not a clean repository path", path)
	}
	held, err := c.HasCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, fmt.Errorf("repoclone: the clone does not hold commit %s", commit)
	}
	spec := commit + ":" + path
	kind, err := c.git(ctx, nil, "cat-file", "-t", spec)
	if err != nil {
		if exitCode(err) == 128 {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if strings.TrimSpace(string(kind)) != "blob" {
		return nil, ErrNotFound
	}
	out := &limitWriter{max: MaxBlobBytes}
	data, err := c.git(ctx, out, "cat-file", "blob", spec)
	if err != nil {
		return nil, err
	}
	if data == nil {
		data = []byte{}
	}
	return data, nil
}
