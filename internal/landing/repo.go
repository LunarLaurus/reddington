package landing

import (
	"bytes"
	"context"
	"encoding/base64"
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

// GitIdentity is the author and committer of the bot's commits. It is public data, given by the operator.
type GitIdentity struct {
	Name  string
	Email string
}

// Repo is the bot's own working copy of one project's repository. It owns Dir: the first Sync makes the clone and marks it,
// and a later Sync resets it to the remote's base branch, discarding anything else in it. A directory that holds other files,
// or a clone this tool did not make, is never touched.
//
// The token, when there is one, reaches git through its environment only: not through a command line, not through the
// remote URL and not through .git/config.
type Repo struct {
	// Dir is the working copy.
	Dir string
	// Remote is the clone URL or path. It may not carry credentials.
	Remote string
	// Base is the branch that landings are made against.
	Base string
	// Bot is the identity of the commits.
	Bot GitIdentity
	// Token is the forge token for pushes and fetches. Empty means none, which suits a local remote.
	Token string
	// Env is the environment git runs in. Nil means the process environment.
	Env []string
	// Timeout bounds one git command. Zero means five minutes.
	Timeout time.Duration
}

const markerName = "reddington-landing"

var (
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/_.-]{0,100}$`)
	shaLike       = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

func validBranch(name string) bool {
	return branchPattern.MatchString(name) && !strings.Contains(name, "..") && !strings.HasSuffix(name, ".lock") &&
		!strings.HasSuffix(name, "/") && !strings.Contains(name, "//")
}

// basicAuth is the value of the Basic header git sends: the token under a fixed user name, which both GitHub and Gitea accept.
func (r *Repo) basicAuth() string {
	return base64.StdEncoding.EncodeToString([]byte("x-access-token:" + r.Token))
}

// scrub removes the token, and the header value made from it, from text that may be shown.
func (r *Repo) scrub(text string) string {
	if r.Token == "" {
		return text
	}
	text = strings.ReplaceAll(text, r.basicAuth(), "<redacted>")
	return strings.ReplaceAll(text, r.Token, "<redacted>")
}

// run runs git in the working copy. network says whether the command talks to the remote, and so gets the token.
func (r *Repo) run(ctx context.Context, network bool, stdin string, args ...string) (string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // G204: fixed git verbs; the arguments are validated names and ids
	cmd.Dir = r.Dir
	env := r.Env
	if env == nil {
		env = os.Environ()
	}
	env = append(append([]string(nil), env...), "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME="+r.Bot.Name, "GIT_AUTHOR_EMAIL="+r.Bot.Email,
		"GIT_COMMITTER_NAME="+r.Bot.Name, "GIT_COMMITTER_EMAIL="+r.Bot.Email)
	if network && r.Token != "" {
		env = append(env, "GIT_CONFIG_COUNT=2",
			"GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+r.basicAuth(),
			"GIT_CONFIG_KEY_1=credential.helper", "GIT_CONFIG_VALUE_1=")
	}
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		verb := "command"
		if len(args) > 0 {
			verb = args[0]
		}
		return "", fmt.Errorf("landing: git %s: %w: %s", verb, errors.New(r.scrub(err.Error())), r.scrub(strings.TrimSpace(stderr.String())))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func (r *Repo) checkConfig() error {
	if strings.TrimSpace(r.Dir) == "" {
		return errors.New("landing: a working directory is required")
	}
	if strings.TrimSpace(r.Remote) == "" {
		return errors.New("landing: the project's remote is required")
	}
	if u, err := url.Parse(r.Remote); err == nil && u.User != nil {
		return errors.New("landing: the remote may not carry credentials; give the token separately")
	}
	if !validBranch(r.Base) {
		return errors.New("landing: the base branch name is not valid")
	}
	if strings.TrimSpace(r.Bot.Name) == "" || strings.TrimSpace(r.Bot.Email) == "" {
		return errors.New("landing: the bot's commit name and email are required")
	}
	return nil
}

// Sync makes the working copy equal to the remote's base branch and returns that commit. It clones when Dir is absent or an
// empty directory.
func (r *Repo) Sync(ctx context.Context) (string, error) {
	if err := r.checkConfig(); err != nil {
		return "", err
	}
	marker := filepath.Join(r.Dir, ".git", markerName)
	entries, err := os.ReadDir(r.Dir)
	switch {
	case errors.Is(err, os.ErrNotExist) || (err == nil && len(entries) == 0):
		if err := os.MkdirAll(filepath.Dir(r.Dir), 0o750); err != nil {
			return "", fmt.Errorf("landing: %w", err)
		}
		if err := os.MkdirAll(r.Dir, 0o750); err != nil {
			return "", fmt.Errorf("landing: %w", err)
		}
		if _, err := r.run(ctx, true, "", "clone", "--quiet", "--no-checkout", "--", r.Remote, "."); err != nil {
			return "", err
		}
		if err := os.WriteFile(marker, []byte("made by reddington-landing; it is reset on every run\n"), 0o600); err != nil {
			return "", fmt.Errorf("landing: %w", err)
		}
	case err != nil:
		return "", fmt.Errorf("landing: %w", err)
	default:
		if _, statErr := os.Stat(marker); statErr != nil {
			return "", fmt.Errorf("landing: %s was not made by this tool and is not empty; give an empty or absent directory", r.Dir)
		}
	}
	ref := "refs/remotes/origin/" + r.Base
	if _, err := r.run(ctx, true, "", "fetch", "--quiet", "origin", "+refs/heads/"+r.Base+":"+ref); err != nil {
		return "", err
	}
	if _, err := r.run(ctx, false, "", "checkout", "--quiet", "--force", "--detach", ref); err != nil {
		return "", err
	}
	if err := r.sweep(ctx); err != nil {
		return "", err
	}
	return r.Head(ctx)
}

// sweep drops every untracked file, ignored ones too. Every caller has just run a forced checkout, which drops the changes
// of tracked files and the files the index holds that the new commit does not.
func (r *Repo) sweep(ctx context.Context) error {
	_, err := r.run(ctx, false, "", "clean", "--quiet", "-d", "--force", "--force", "-x")
	return err
}

// Head is the commit the working copy is at.
func (r *Repo) Head(ctx context.Context) (string, error) {
	return r.run(ctx, false, "", "rev-parse", "HEAD")
}

// Reset puts the working copy at the commit sha, discarding every change.
func (r *Repo) Reset(ctx context.Context, sha string) error {
	if !shaLike.MatchString(sha) {
		return errors.New("landing: a full commit id is required")
	}
	if _, err := r.run(ctx, false, "", "checkout", "--quiet", "--force", "--detach", sha); err != nil {
		return err
	}
	return r.sweep(ctx)
}

// StartBranch points the branch name at sha and checks it out.
func (r *Repo) StartBranch(ctx context.Context, name, sha string) error {
	if !validBranch(name) || !shaLike.MatchString(sha) {
		return errors.New("landing: a valid branch name and a full commit id are required")
	}
	if _, err := r.run(ctx, false, "", "checkout", "--quiet", "--force", "-B", name, sha); err != nil {
		return err
	}
	return r.sweep(ctx)
}

// ReplaceTree makes the index and the working tree equal to the tree of sha, and leaves HEAD where it is. The next commit then
// sits on the branch's history with the tree of sha plus whatever is changed after this, which is how a retry removes a
// function without rewriting a pushed commit.
func (r *Repo) ReplaceTree(ctx context.Context, sha string) error {
	if !shaLike.MatchString(sha) {
		return errors.New("landing: a full commit id is required")
	}
	if _, err := r.run(ctx, false, "", "read-tree", "--reset", "-u", sha); err != nil {
		return err
	}
	_, err := r.run(ctx, false, "", "clean", "--quiet", "-d", "--force", "--force", "-x")
	return err
}

// CommitAll stages everything and commits it with the bot's identity. A commit with no change is an error.
func (r *Repo) CommitAll(ctx context.Context, message string) (string, error) {
	if strings.TrimSpace(message) == "" {
		return "", errors.New("landing: a commit message is required")
	}
	if _, err := r.run(ctx, false, "", "add", "--all"); err != nil {
		return "", err
	}
	status, err := r.run(ctx, false, "", "status", "--porcelain")
	if err != nil {
		return "", err
	}
	if status == "" {
		return "", errors.New("landing: nothing changed, so there is nothing to commit")
	}
	if _, err := r.run(ctx, false, message, "commit", "--quiet", "--file=-"); err != nil {
		return "", err
	}
	return r.Head(ctx)
}

// MergeCommit finds the merge commit that put head on the base branch. It syncs the working copy to the remote's base branch and
// walks the branch's first-parent history from the tip down to baseSHA for the commit whose second parent is head, which is
// what a merge commit of the pull request has. A forge that squashed or rebased leaves no such commit, and that is an error.
func (r *Repo) MergeCommit(ctx context.Context, baseSHA, head string) (string, error) {
	if !shaLike.MatchString(baseSHA) || !shaLike.MatchString(head) {
		return "", errors.New("landing: full commit ids are required")
	}
	tip, err := r.Sync(ctx)
	if err != nil {
		return "", err
	}
	out, err := r.run(ctx, false, "", "log", "--first-parent", "--format=%H %P", baseSHA+".."+tip)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[2] == head && shaLike.MatchString(fields[0]) {
			return fields[0], nil
		}
	}
	return "", errors.New("landing: the base branch holds no merge commit of the pull request's head")
}

// Push sends the branch to the remote under the same name. It never forces: a branch that has diverged is refused.
func (r *Repo) Push(ctx context.Context, branch string) error {
	if !validBranch(branch) {
		return errors.New("landing: a valid branch name is required")
	}
	_, err := r.run(ctx, true, "", "push", "--quiet", "origin", "refs/heads/"+branch+":refs/heads/"+branch)
	return err
}

// RemoteHas says whether the remote already holds the branch.
func (r *Repo) RemoteHas(ctx context.Context, branch string) (bool, error) {
	if !validBranch(branch) {
		return false, errors.New("landing: a valid branch name is required")
	}
	out, err := r.run(ctx, true, "", "ls-remote", "--heads", "origin", "refs/heads/"+branch)
	return out != "", err
}
