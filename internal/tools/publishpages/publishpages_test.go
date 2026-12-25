package publishpages

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, dir, name string, size int, fill byte) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	for i := range data {
		data[i] = fill
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSiteFilesListsEverythingInOrder(t *testing.T) {
	site := t.TempDir()
	put(t, site, "progress.json", 10, 'a')
	put(t, site, "b.js", 10, 'b')
	put(t, site, "a/z.css", 10, 'c')
	put(t, site, "a.html", 10, 'd')
	got, err := SiteFiles(site)
	if err != nil || strings.Join(got, ",") != "a/z.css,a.html,b.js,progress.json" {
		t.Fatalf("files = %v, err %v", got, err)
	}
}

func TestSiteFilesRefusesWhatMustNeverBePublished(t *testing.T) {
	site := t.TempDir()
	put(t, site, "ok.html", 10, 'a')
	put(t, site, "game.EXE", 10, 'b')
	put(t, site, "huge.js", maxFileBytes+1, 'c')
	put(t, site, "inner/.git/config", 10, 'd')
	_, err := SiteFiles(site)
	var e *Error
	if err == nil || !errorsAs(err, &e) {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{"refused: ", "game.EXE (a .exe file must never be published)", "huge.js (over 1048576 bytes)",
		"inner/.git/config (inside a .git folder)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
	if strings.Contains(err.Error(), "ok.html") {
		t.Errorf("a clean file was refused: %v", err)
	}
	if _, err := SiteFiles(filepath.Join(site, "missing")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("a missing folder: %v", err)
	}
}

func errorsAs(err error, target **Error) bool {
	e, ok := err.(*Error) //nolint:errorlint // the test checks the type the package returns
	if ok {
		*target = e
	}
	return ok
}

func gitOK(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput() //nolint:gosec // G204: a test running git
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestPublishStagesCommitsAndPushesTheSite(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitOK(t, repo, "init", "-q")
	if _, _, err := SourceIdentity(repo); err != nil {
		t.Skip("no git identity configured on this machine")
	}
	remote := filepath.Join(t.TempDir(), "remote.git")
	gitOK(t, t.TempDir(), "init", "-q", "--bare", remote)
	site := t.TempDir()
	put(t, site, "index.html", 20, 'a')
	put(t, site, "data/progress.json", 20, 'b')
	opt := Options{Site: site, Remote: remote, Repo: repo, Branch: "gh-pages", Message: DefaultMessage}

	report, err := Publish(opt)
	if err != nil || report != "would publish 3 changed file(s) to gh-pages (use --push to publish)" {
		t.Fatalf("dry run: %q, %v", report, err)
	}
	if out, _ := exec.Command("git", "-C", remote, "branch", "--list").Output(); len(out) != 0 { //nolint:gosec // G204: a test running git
		t.Fatalf("a dry run reached the remote: %q", out)
	}

	opt.Push = true
	report, err = Publish(opt)
	if err != nil || !strings.HasPrefix(report, "published 3 changed file(s) to gh-pages at ") {
		t.Fatalf("push: %q, %v", report, err)
	}
	if files := gitOK(t, remote, "ls-tree", "-r", "--name-only", "gh-pages"); files != ".nojekyll\ndata/progress.json\nindex.html" {
		t.Fatalf("remote files:\n%s", files)
	}
	name, email, _ := SourceIdentity(repo)
	if got := gitOK(t, remote, "log", "-1", "--format=%an|%ae|%s", "gh-pages"); got != name+"|"+email+"|"+DefaultMessage {
		t.Fatalf("commit = %q", got)
	}

	report, err = Publish(opt)
	if err != nil || report != "up to date: nothing to publish" {
		t.Fatalf("second run: %q, %v", report, err)
	}

	// A changed file and a removed one: the branch follows the site, and the old commit stays.
	put(t, site, "index.html", 21, 'z')
	if err := os.Remove(filepath.Join(site, "data", "progress.json")); err != nil {
		t.Fatal(err)
	}
	report, err = Publish(opt)
	if err != nil || !strings.HasPrefix(report, "published 2 changed file(s) to gh-pages at ") {
		t.Fatalf("update: %q, %v", report, err)
	}
	if count := gitOK(t, remote, "rev-list", "--count", "gh-pages"); count != "2" {
		t.Fatalf("commits = %s", count)
	}
}

func TestPublishRefusesBeforeAnythingIsStaged(t *testing.T) {
	site := t.TempDir()
	put(t, site, "x.dll", 5, 'a')
	if _, err := Publish(Options{Site: site, Remote: "unused", Repo: t.TempDir(), Branch: "gh-pages"}); err == nil ||
		!strings.Contains(err.Error(), "x.dll (a .dll file must never be published)") {
		t.Fatalf("err = %v", err)
	}
}
