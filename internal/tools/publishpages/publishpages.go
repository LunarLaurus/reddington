// Package publishpages publishes the static progress site to the gh-pages branch with plain git and no third-party code. It
// is the Go form of the scaffold's tools/publish_pages.py.
//
// Only the contents of the site folder are published, plus an empty .nojekyll marker. Without Push nothing leaves the machine:
// the report says what would be published. A site that holds a game, compiler or archive file type, or any file over 1 MiB,
// is refused before anything is staged, so a stray file cannot reach a public branch.
package publishpages

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// maxFileBytes is the largest file the site may hold.
const maxFileBytes = 1024 * 1024

// DefaultMessage is the commit message of a publication.
const DefaultMessage = "chore: update progress data"

var forbiddenSuffixes = map[string]bool{".exe": true, ".dll": true, ".obj": true, ".lib": true, ".iso": true, ".zip": true,
	".bin": true, ".img": true, ".cue": true, ".res": true, ".map": true, ".tds": true}

// Error is a refusal or a git failure; its message says what to fix.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

func fail(format string, args ...any) error { return &Error{fmt.Sprintf(format, args...)} }

// Options say what to publish and where.
type Options struct {
	// Site is the folder to publish.
	Site string
	// Remote is the URL or path of the repository to publish to.
	Remote string
	// Repo is the source repository: its git identity is the commit's.
	Repo string
	// Branch is the branch to publish on.
	Branch string
	// Message is the commit message.
	Message string
	// Push commits and pushes; without it nothing leaves the machine.
	Push bool
}

// SiteFiles lists every file of the site, sorted, or fails when the folder is missing or holds a refused file.
func SiteFiles(site string) ([]string, error) {
	if st, err := os.Stat(site); err != nil || !st.IsDir() {
		return nil, fail("the site folder %s does not exist", site)
	}
	var files []string
	err := filepath.WalkDir(site, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(site, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return lessParts(files[i], files[j]) })
	var refused []string
	for _, rel := range files {
		path := filepath.Join(site, filepath.FromSlash(rel))
		suffix := strings.ToLower(filepath.Ext(rel))
		st, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		switch {
		case forbiddenSuffixes[suffix]:
			refused = append(refused, fmt.Sprintf("%s (a %s file must never be published)", rel, suffix))
		case st.Size() > maxFileBytes:
			refused = append(refused, fmt.Sprintf("%s (over %d bytes)", rel, maxFileBytes))
		case hasPart(rel, ".git"):
			refused = append(refused, fmt.Sprintf("%s (inside a .git folder)", rel))
		}
	}
	if len(refused) > 0 {
		return nil, fail("refused: %s", strings.Join(refused, "; "))
	}
	return files, nil
}

func hasPart(rel, name string) bool {
	for _, p := range strings.Split(rel, "/") {
		if p == name {
			return true
		}
	}
	return false
}

// lessParts orders paths by their parts, folder by folder, as pathlib orders them.
func lessParts(a, b string) bool {
	pa, pb := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

// git runs git in work and returns what it printed; a failure is an Error when check is set.
func git(work string, check bool, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", work}, args...)...) //nolint:gosec // G204: git with fixed arguments
	out, err := cmd.Output()
	var stderr string
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		stderr = string(ee.Stderr)
	}
	if err != nil && check {
		text := strings.TrimSpace(stderr)
		if text == "" {
			text = strings.TrimSpace(string(out))
		}
		return "", fail("git %s failed: %s", strings.Join(args, " "), text)
	}
	return string(out), nil
}

func remoteHasBranch(remote, branch string) bool {
	return exec.Command("git", "ls-remote", "--exit-code", "--heads", remote, branch).Run() == nil //nolint:gosec // G204: fixed arguments
}

// DefaultRemote is the origin of the source repository.
func DefaultRemote(repo string) (string, error) {
	out, err := exec.Command("git", "-C", repo, "remote", "get-url", "origin").Output() //nolint:gosec // G204: fixed arguments
	if err != nil {
		return "", fail("no --remote given and this repository has no `origin`")
	}
	return strings.TrimSpace(string(out)), nil
}

// SourceIdentity is the (name, email) git resolves for the source repository. It refuses when either is missing, so a commit
// is never made under some other identity: a public branch must not carry a personal address.
func SourceIdentity(repo string) (name, email string, err error) {
	get := func(key string) string {
		out, _ := exec.Command("git", "-C", repo, "config", key).Output() //nolint:gosec // G204: fixed arguments
		return strings.TrimSpace(string(out))
	}
	name, email = get("user.name"), get("user.email")
	if name == "" || email == "" {
		return "", "", fail("the source repository %s has no git identity (user.name and user.email) configured", repo)
	}
	return name, email, nil
}

// Publish stages the site on the branch and, with Push, commits and pushes it. It returns a one-line report.
func Publish(opt Options) (string, error) {
	files, err := SiteFiles(opt.Site)
	if err != nil {
		return "", err
	}
	name, email, err := SourceIdentity(opt.Repo)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "pages-")
	if err != nil {
		return "", err
	}
	defer removeAll(tmp)
	work := filepath.Join(tmp, "work")
	if remoteHasBranch(opt.Remote, opt.Branch) {
		cmd := exec.Command("git", "clone", "--quiet", "--single-branch", "--branch", opt.Branch, opt.Remote, work) //nolint:gosec // G204: git with the operator's arguments
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fail("clone of %s failed: %s", opt.Branch, strings.TrimSpace(string(out)))
		}
	} else {
		if err := os.Mkdir(work, 0o755); err != nil { //nolint:gosec // G301: a scratch folder
			return "", err
		}
		for _, args := range [][]string{{"init", "-q"}, {"checkout", "-q", "--orphan", opt.Branch}, {"remote", "add", "origin", opt.Remote}} {
			if _, err := git(work, true, args...); err != nil {
				return "", err
			}
		}
	}
	children, err := os.ReadDir(work)
	if err != nil {
		return "", err
	}
	for _, c := range children {
		if c.Name() != ".git" {
			removeAll(filepath.Join(work, c.Name()))
		}
	}
	for _, rel := range files {
		target := filepath.Join(work, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // G301: a scratch folder
			return "", err
		}
		if err := copyFile(filepath.Join(opt.Site, filepath.FromSlash(rel)), target); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(work, ".nojekyll"), nil, 0o644); err != nil { //nolint:gosec // G306: a scratch file
		return "", err
	}
	if _, err := git(work, true, "add", "-A"); err != nil {
		return "", err
	}
	status, err := git(work, true, "status", "--porcelain")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(status) == "" {
		return "up to date: nothing to publish", nil
	}
	names, err := git(work, true, "diff", "--cached", "--name-only")
	if err != nil {
		return "", err
	}
	changed := len(strings.Fields(names))
	if !opt.Push {
		return fmt.Sprintf("would publish %d changed file(s) to %s (use --push to publish)", changed, opt.Branch), nil
	}
	for _, args := range [][]string{{"config", "user.name", name}, {"config", "user.email", email},
		{"commit", "-q", "-m", opt.Message}, {"push", "-q", "origin", "HEAD:" + opt.Branch}} {
		if _, err := git(work, true, args...); err != nil {
			return "", err
		}
	}
	head, err := git(work, true, "rev-parse", "--short", "HEAD")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("published %d changed file(s) to %s at %s", changed, opt.Branch, strings.TrimSpace(head)), nil
}

// removeAll removes a folder, making read-only files writable first (git's object files are read-only on Windows).
func removeAll(path string) {
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			_ = os.Chmod(p, 0o700) //nolint:gosec // G302: a scratch folder that is about to go
		}
		return nil
	})
	_ = os.RemoveAll(path)
}

func copyFile(from, to string) error {
	in, err := os.Open(from) //nolint:gosec // G304: a file of the site
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(to) //nolint:gosec // G304: a scratch file
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
