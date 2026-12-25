package repoclone

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// gitIn runs git in dir with a fixed identity and no signing, and returns its trimmed output.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
		"-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, errOut.String())
	}
	return strings.TrimSpace(out.String())
}

// commitFile writes a file in the working repository, commits it and returns the new commit.
func commitFile(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "--", name)
	gitIn(t, dir, "commit", "--quiet", "-m", "change "+name)
	return gitIn(t, dir, "rev-parse", "HEAD")
}

func newRemote(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitIn(t, dir, "init", "--quiet")
	return dir
}

func openClone(t *testing.T, remote string) *Clone {
	t.Helper()
	c, err := Open(context.Background(), filepath.Join(t.TempDir(), "repos", "clone"), remote, Options{AllowLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFetchThenShowReadsAFileAtACommit(t *testing.T) {
	remote := newRemote(t)
	first := commitFile(t, remote, ".reddington/functions.toml", "one\n")
	second := commitFile(t, remote, ".reddington/functions.toml", "two\n")
	c := openClone(t, remote)
	ctx := context.Background()
	if ok, err := c.HasCommit(ctx, first); err != nil || ok {
		t.Fatalf("HasCommit before the fetch = %v, %v; want false", ok, err)
	}
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	for commit, want := range map[string]string{first: "one\n", second: "two\n"} {
		got, err := c.Show(ctx, commit, ".reddington/functions.toml")
		if err != nil || string(got) != want {
			t.Errorf("Show(%s) = %q, %v; want %q", commit, got, err, want)
		}
	}
	if ok, err := c.HasCommit(ctx, first); err != nil || !ok {
		t.Fatalf("HasCommit after the fetch = %v, %v; want true", ok, err)
	}
}

func TestShowKeepsTheBytesOfAnEmptyFileAndRefusesWhatIsNotAFile(t *testing.T) {
	remote := newRemote(t)
	commitFile(t, remote, "dir/empty.toml", "")
	head := gitIn(t, remote, "rev-parse", "HEAD")
	c := openClone(t, remote)
	ctx := context.Background()
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Show(ctx, head, "dir/empty.toml"); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty file = %v, %v; want a non-nil empty slice", got, err)
	}
	for _, path := range []string{"dir", "dir/missing.toml"} {
		if _, err := c.Show(ctx, head, path); !errors.Is(err, ErrNotFound) {
			t.Errorf("Show(%q) = %v, want ErrNotFound", path, err)
		}
	}
}

func TestShowOfACommitTheCloneLacksIsAnErrorNotAMissingFile(t *testing.T) {
	remote := newRemote(t)
	commitFile(t, remote, "a.toml", "one\n")
	c := openClone(t, remote)
	ctx := context.Background()
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Show(ctx, strings.Repeat("e", 40), "a.toml"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Show of a commit the clone does not hold = %v, want an error that is not ErrNotFound", err)
	}
}

func TestShowRefusesAnUnsafeCommitOrPathBeforeRunningGit(t *testing.T) {
	c := openClone(t, newRemote(t))
	ctx := context.Background()
	good := strings.Repeat("a", 40)
	for _, commit := range []string{"", "HEAD", "main", "--all", strings.Repeat("A", 40), strings.Repeat("a", 39), strings.Repeat("a", 64)} {
		if _, err := c.Show(ctx, commit, "a.toml"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Show with commit %q = %v, want a validation error", commit, err)
		}
	}
	for _, path := range []string{"", "/etc/passwd", "../x", "a/../b", "-rf", "a:b", "a//b", "a/", ".", "a/./b", "a b", "a\\b", "a\nb"} {
		if _, err := c.Show(ctx, good, path); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Show with path %q = %v, want a validation error", path, err)
		}
	}
}

func TestIsAncestorSeparatesNoFromAnError(t *testing.T) {
	remote := newRemote(t)
	root := commitFile(t, remote, "a", "1")
	gitIn(t, remote, "checkout", "--quiet", "-b", "side")
	side := commitFile(t, remote, "b", "2")
	gitIn(t, remote, "checkout", "--quiet", "main")
	tip := commitFile(t, remote, "c", "3")
	c := openClone(t, remote)
	ctx := context.Background()
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, a, b string
		want       bool
	}{{"parent of tip", root, tip, true}, {"itself", tip, tip, true}, {"tip of root", tip, root, false}, {"sibling", side, tip, false}}
	for _, tc := range cases {
		if got, err := c.IsAncestor(ctx, tc.a, tc.b); err != nil || got != tc.want {
			t.Errorf("%s: IsAncestor = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	if got, err := c.IsAncestor(ctx, strings.Repeat("e", 40), tip); err == nil || got {
		t.Errorf("a commit the clone does not hold = %v, %v; want an error and not a no", got, err)
	}
}

func TestDefaultBranchAndOnBranch(t *testing.T) {
	remote := newRemote(t)
	onMain := commitFile(t, remote, "a", "1")
	gitIn(t, remote, "checkout", "--quiet", "-b", "feature")
	onFeature := commitFile(t, remote, "b", "2")
	gitIn(t, remote, "checkout", "--quiet", "main")
	c := openClone(t, remote)
	ctx := context.Background()
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	branch, err := c.DefaultBranch(ctx)
	if err != nil || branch != "main" {
		t.Fatalf("DefaultBranch = %q, %v; want main", branch, err)
	}
	if ok, err := c.OnBranch(ctx, onMain, branch); err != nil || !ok {
		t.Errorf("a commit of main: OnBranch = %v, %v; want true", ok, err)
	}
	if ok, err := c.OnBranch(ctx, onFeature, branch); err != nil || ok {
		t.Errorf("a commit only on a feature branch: OnBranch = %v, %v; want false", ok, err)
	}
	if _, err := c.OnBranch(ctx, onMain, "--all"); err == nil {
		t.Error("an unsafe branch name was accepted")
	}
}

func TestFetchPicksUpNewCommitsAndPrunesNothingItNeeds(t *testing.T) {
	remote := newRemote(t)
	first := commitFile(t, remote, "a", "1")
	c := openClone(t, remote)
	ctx := context.Background()
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	second := commitFile(t, remote, "a", "2")
	if ok, _ := c.HasCommit(ctx, second); ok {
		t.Fatal("the clone holds a commit it never fetched")
	}
	if err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.HasCommit(ctx, second); err != nil || !ok {
		t.Fatalf("HasCommit after the second fetch = %v, %v", ok, err)
	}
	if ok, err := c.IsAncestor(ctx, first, second); err != nil || !ok {
		t.Fatalf("IsAncestor = %v, %v", ok, err)
	}
}

func TestOpenRefusesARemoteThatIsNotAPublicURL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "c")
	ctx := context.Background()
	for _, remote := range []string{"", "-u", "ext::sh -c id", "ssh://git@example.org/x.git", "git://example.org/x.git",
		"https://user:secret@example.org/x.git", "https:///nohost", "https://exa\nmple.org/x"} {
		if _, err := Open(ctx, dir, remote, Options{AllowLocal: true}); err == nil {
			t.Errorf("Open accepted the remote %q", remote)
		}
	}
	if _, err := Open(ctx, dir, "/some/local/path", Options{}); err == nil {
		t.Error("a local path was accepted without AllowLocal")
	}
	if _, err := Open(ctx, dir, "https://example.org/x.git", Options{}); err != nil {
		t.Errorf("a public https URL was refused: %v", err)
	}
}

func TestAPlainHTTPRemoteNeedsAllowHTTP(t *testing.T) {
	ctx := context.Background()
	const remote = "http://example.org/x.git"
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "c"), remote, Options{}); err == nil {
		t.Error("an http remote was accepted without AllowHTTP")
	}
	c, err := Open(ctx, filepath.Join(t.TempDir(), "c"), remote, Options{AllowHTTP: true})
	if err != nil {
		t.Fatalf("an http remote was refused with AllowHTTP: %v", err)
	}
	if !slices.Contains(c.env, "GIT_ALLOW_PROTOCOL=https:http") {
		t.Errorf("env = %v; want GIT_ALLOW_PROTOCOL=https:http", c.env)
	}
	c, err = Open(ctx, filepath.Join(t.TempDir(), "c"), "https://example.org/x.git", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.env, "GIT_ALLOW_PROTOCOL=https") {
		t.Errorf("env = %v; want GIT_ALLOW_PROTOCOL=https, so a redirect to http is refused too", c.env)
	}
}

func TestValidPath(t *testing.T) {
	for _, p := range []string{".reddington/config.toml", ".reddington/functions.toml", "a", "src/a.cpp", "a-b/c_d.e"} {
		if !ValidPath(p) {
			t.Errorf("ValidPath(%q) = false", p)
		}
	}
}
