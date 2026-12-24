package landing

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// isolateGit keeps the test away from the developer's git configuration, so no identity or hook comes from outside.
func isolateGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	for _, name := range []string{"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL"} {
		t.Setenv(name, "")
	}
}

// git runs a plain git command for a test's own set-up, with a throw-away identity in the environment only.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Setup", "GIT_AUTHOR_EMAIL=setup@example.invalid",
		"GIT_COMMITTER_NAME=Setup", "GIT_COMMITTER_EMAIL=setup@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// remoteWith makes a bare repository with a main branch holding the given files, and returns its path.
func remoteWith(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	git(t, root, "init", "--bare", "--initial-branch=main", remote)
	seed := filepath.Join(root, "seed")
	git(t, root, "init", "--initial-branch=main", seed)
	for name, body := range files {
		write(t, filepath.Join(seed, name), body)
	}
	git(t, seed, "add", "-A")
	git(t, seed, "commit", "-q", "-m", "chore: seed")
	git(t, seed, "push", "-q", remote, "main")
	return remote
}

func newRepo(t *testing.T, remote string) *Repo {
	t.Helper()
	return &Repo{Dir: filepath.Join(t.TempDir(), "work"), Remote: remote, Base: "main",
		Bot: GitIdentity{Name: "Landing Bot", Email: "bot@users.noreply.example"}}
}

func TestSyncClonesAndThenFollowsTheRemote(t *testing.T) {
	isolateGit(t)
	remote := remoteWith(t, map[string]string{"STATUS.md": "one\n"})
	repo := newRepo(t, remote)
	ctx := context.Background()
	first, err := repo.Sync(ctx)
	if err != nil || len(first) != 40 {
		t.Fatalf("sync = %q, %v", first, err)
	}
	// The remote moves on; a dirty file and a stray file of ours are swept away.
	other := filepath.Join(t.TempDir(), "other")
	git(t, filepath.Dir(other), "clone", "-q", remote, other)
	write(t, filepath.Join(other, "STATUS.md"), "two\n")
	git(t, other, "commit", "-q", "-am", "chore: two")
	git(t, other, "push", "-q", "origin", "main")
	write(t, filepath.Join(repo.Dir, "STATUS.md"), "dirty\n")
	write(t, filepath.Join(repo.Dir, "stray.txt"), "x\n")
	second, err := repo.Sync(ctx)
	if err != nil || second == first {
		t.Fatalf("second sync = %q, %v (first %q)", second, err, first)
	}
	if got, _ := os.ReadFile(filepath.Join(repo.Dir, "STATUS.md")); string(got) != "two\n" {
		t.Fatalf("STATUS.md = %q", got)
	}
	if _, err := os.Stat(filepath.Join(repo.Dir, "stray.txt")); err == nil {
		t.Fatal("a stray file survived the sync")
	}
}

func TestSyncRefusesADirectoryItDidNotMake(t *testing.T) {
	isolateGit(t)
	remote := remoteWith(t, map[string]string{"a": "a\n"})
	repo := newRepo(t, remote)
	write(t, filepath.Join(repo.Dir, "precious.txt"), "mine\n")
	if _, err := repo.Sync(context.Background()); err == nil {
		t.Fatal("a directory with someone's files was taken over")
	}
	if _, err := os.Stat(filepath.Join(repo.Dir, "precious.txt")); err != nil {
		t.Fatal("the file was removed")
	}
	// A clone of the right repository that this tool did not make is refused too.
	other := filepath.Join(t.TempDir(), "clone")
	git(t, filepath.Dir(other), "clone", "-q", remote, other)
	repo.Dir = other
	if _, err := repo.Sync(context.Background()); err == nil {
		t.Fatal("somebody's own clone was taken over")
	}
}

func TestSyncRefusesACloneURLWithCredentials(t *testing.T) {
	isolateGit(t)
	repo := newRepo(t, "https://user:secret@example.invalid/o/r.git")
	if _, err := repo.Sync(context.Background()); err == nil {
		t.Fatal("a URL with a password was accepted")
	}
	repo.Remote = ""
	if _, err := repo.Sync(context.Background()); err == nil {
		t.Fatal("an empty remote was accepted")
	}
}

func TestACommitCarriesTheBotIdentityAndNothingFromTheConfiguration(t *testing.T) {
	isolateGit(t)
	repo := newRepo(t, remoteWith(t, map[string]string{"a": "a\n"}))
	ctx := context.Background()
	base, err := repo.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.StartBranch(ctx, "landing/x", base); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(repo.Dir, "src", "f.cpp"), "int f;\n")
	sha, err := repo.CommitAll(ctx, "feat: Match 1 function\n\nbody\n\nCo-authored-by: Credit <c@example.invalid>\n")
	if err != nil || len(sha) != 40 {
		t.Fatalf("commit = %q, %v", sha, err)
	}
	got := git(t, repo.Dir, "log", "-1", "--format=%an|%ae|%cn|%ce|%s")
	if got != "Landing Bot|bot@users.noreply.example|Landing Bot|bot@users.noreply.example|feat: Match 1 function" {
		t.Fatalf("commit = %q", got)
	}
	if cfg, _ := os.ReadFile(filepath.Join(repo.Dir, ".git", "config")); strings.Contains(string(cfg), "user") {
		t.Fatalf("an identity was written to .git/config:\n%s", cfg)
	}
	if head, _ := repo.Head(ctx); head != sha {
		t.Fatalf("head = %q, want %q", head, sha)
	}
}

func TestAnEmptyCommitIsRefused(t *testing.T) {
	isolateGit(t)
	repo := newRepo(t, remoteWith(t, map[string]string{"a": "a\n"}))
	ctx := context.Background()
	base, _ := repo.Sync(ctx)
	if err := repo.StartBranch(ctx, "landing/x", base); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CommitAll(ctx, "feat: nothing\n"); err == nil {
		t.Fatal("a commit with no change was made")
	}
}

func TestPushNeverForcesAndTheBranchIsFoundOnTheRemote(t *testing.T) {
	isolateGit(t)
	remote := remoteWith(t, map[string]string{"a": "a\n"})
	repo := newRepo(t, remote)
	ctx := context.Background()
	base, _ := repo.Sync(ctx)
	if has, err := repo.RemoteHas(ctx, "landing/x"); err != nil || has {
		t.Fatalf("has = %v, %v before any push", has, err)
	}
	if err := repo.StartBranch(ctx, "landing/x", base); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(repo.Dir, "one.txt"), "1\n")
	if _, err := repo.CommitAll(ctx, "feat: one\n"); err != nil {
		t.Fatal(err)
	}
	if err := repo.Push(ctx, "landing/x"); err != nil {
		t.Fatal(err)
	}
	if has, err := repo.RemoteHas(ctx, "landing/x"); err != nil || !has {
		t.Fatalf("has = %v, %v after the push", has, err)
	}
	// A different history under the same branch name is refused, not forced.
	if err := repo.StartBranch(ctx, "landing/x", base); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(repo.Dir, "two.txt"), "2\n")
	if _, err := repo.CommitAll(ctx, "feat: two\n"); err != nil {
		t.Fatal(err)
	}
	if err := repo.Push(ctx, "landing/x"); err == nil {
		t.Fatal("a diverging push was accepted")
	}
	if got := git(t, remote, "log", "-1", "--format=%s", "landing/x"); got != "feat: one" {
		t.Fatalf("the remote branch now holds %q", got)
	}
}

func TestReplaceTreeGivesTheTreeOfAnotherCommitUnderTheSameHead(t *testing.T) {
	isolateGit(t)
	repo := newRepo(t, remoteWith(t, map[string]string{"a": "a\n"}))
	ctx := context.Background()
	base, _ := repo.Sync(ctx)
	if err := repo.StartBranch(ctx, "landing/x", base); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(repo.Dir, "src", "f.cpp"), "int f;\n")
	first, err := repo.CommitAll(ctx, "feat: add f\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceTree(ctx, base); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repo.Dir, "src", "f.cpp")); err == nil {
		t.Fatal("the added file is still there")
	}
	if head, _ := repo.Head(ctx); head != first {
		t.Fatal("ReplaceTree moved HEAD")
	}
	write(t, filepath.Join(repo.Dir, "src", "g.cpp"), "int g;\n")
	second, err := repo.CommitAll(ctx, "fix: swap f for g\n")
	if err != nil {
		t.Fatal(err)
	}
	if parent := git(t, repo.Dir, "rev-parse", second+"^"); parent != first {
		t.Fatalf("the new commit sits on %s, not on the earlier trial", parent)
	}
	if got := git(t, repo.Dir, "ls-tree", "-r", "--name-only", second); strings.Contains(got, "f.cpp") || !strings.Contains(got, "g.cpp") {
		t.Fatalf("tree = %q", got)
	}
}

func TestScrubHidesTheTokenInEveryFormItTakes(t *testing.T) {
	r := &Repo{Token: "tok-secret-value"}
	basic := r.basicAuth()
	for _, in := range []string{"x tok-secret-value y", "Authorization: Basic " + basic, "a " + basic + " b"} {
		got := r.scrub(in)
		if strings.Contains(got, "tok-secret-value") || strings.Contains(got, basic) {
			t.Fatalf("scrub(%q) = %q", in, got)
		}
	}
	if (&Repo{}).scrub("plain") != "plain" {
		t.Fatal("scrub changed a text with no token")
	}
}
