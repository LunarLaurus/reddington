package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const generated = "## v0.2.0\n\n\n### Features\n- feat: a thing (#2)\n\n[Full changelog](https://example/compare)\n"

const old = "# Changelog\n\n## v0.1.0 - 2026-01-02\n\nfirst\n\n## 2025-12-01 - by hand\n\nolder\n"

func TestOnlyTheReleaseNotesSectionIsTakenFromAPullRequest(t *testing.T) {
	body := "Private words.\r\n\r\n## Release Notes\r\n<!-- say what changed -->\r\nA change.\r\n\r\n### Detail\r\nmore\r\n\r\n## Testing\r\nsecret host\r\n"
	rest, section := splitNotes(body)
	if section != "A change.\n\n### Detail\nmore" {
		t.Errorf("section %q", section)
	}
	if !strings.Contains(rest, "Private words.") || !strings.Contains(rest, "secret host") || strings.Contains(rest, "A change.") {
		t.Errorf("rest %q", rest)
	}
	if _, section := splitNotes("```\n## Release notes\nquoted\n```\n"); section != "" {
		t.Errorf("a heading in a code block was read: %q", section)
	}
	if _, section := splitNotes("no such section"); section != "" {
		t.Errorf("section %q", section)
	}
}

func TestTheSectionIsPutOnAReleaseOnce(t *testing.T) {
	once := releaseBody(generated, "A change.")
	if twice := releaseBody(once, "A change."); twice != once {
		t.Errorf("a second run changed the body:\n%s\n---\n%s", once, twice)
	}
	if strings.Count(once, "A change.") != 1 || !strings.Contains(once, "feat: a thing") {
		t.Errorf("body:\n%s", once)
	}
}

func TestAnEntryKeepsItsHeadingsUnderItsOwn(t *testing.T) {
	got := entry("v0.2.0", "2026-02-03", releaseBody(generated, "Press<br>here."))
	for _, want := range []string{"## v0.2.0 - 2026-02-03\n\n### Features\n", "\n### Release notes\n", "Press[br]here."} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Count(got, "\n## ") != 0 {
		t.Errorf("a second level heading:\n%s", got)
	}
}

func TestAnEntryPassesTheMarkdownCheck(t *testing.T) {
	body := "- feat: \u201cquoted\u201d it\u2019s a\u2192b\u2026 \u2014 \u00e9\n" +
		"Keep `a <br> b` as code.\n\n| a | b |\n|---|---|\n| 1 |\n\nafter\n\n~~~\nleft open <br>"
	got := entry("v0.2.0", "2026-02-03", body)
	for _, r := range got {
		if r > 127 {
			t.Fatalf("non-ASCII %q in:\n%s", r, got)
		}
	}
	for _, want := range []string{
		`- feat: "quoted" it's a->b... - ?`,
		"Keep `a <br> b` as code.",
		"```\n| a | b |\n|---|---|\n| 1 |\n```\n",
		"~~~\nleft open <br>\n~~~\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	even := "| a | b |\n|---|---|\n| 1 | 2 |"
	if got := entry("v0.2.0", "2026-02-03", even); !strings.HasSuffix(got, "\n\n"+even+"\n") {
		t.Errorf("an even table was changed:\n%s", got)
	}
}

func TestAnEntryGoesByItsVersionAndOnlyOnce(t *testing.T) {
	text := "## v0.2.0 - 2026-02-03\n\nnew\n"
	got := insert(old, "v0.2.0", text)
	if got != "# Changelog\n\n"+text+"\n## v0.1.0 - 2026-01-02\n\nfirst\n\n## 2025-12-01 - by hand\n\nolder\n" {
		t.Errorf("got:\n%s", got)
	}
	if again := insert(got, "v0.2.0", text); again != got {
		t.Errorf("entered twice:\n%s", again)
	}
	// A late rerun of an earlier release goes below the later one.
	late := insert(got, "v0.1.5", "## v0.1.5 - 2026-01-09\n\nmiddle\n")
	if a, b, c := strings.Index(late, "v0.2.0"), strings.Index(late, "v0.1.5"), strings.Index(late, "v0.1.0"); a > b || b > c {
		t.Errorf("out of order:\n%s", late)
	}
}

func TestARunWithoutAnAuthorIsRefused(t *testing.T) {
	o := options{tag: "v0.2.0", api: "a", token: "t", name: "bot", email: "bot@example.invalid"}
	if !o.complete() {
		t.Error("a complete run is refused")
	}
	for _, blank := range []func(*options){func(o *options) { o.name = "" }, func(o *options) { o.email = "" }} {
		part := o
		blank(&part)
		if part.complete() {
			t.Errorf("taken without an author: %q %q", part.name, part.email)
		}
	}
}

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func TestARecordedReleaseIsPushedOnce(t *testing.T) {
	root := t.TempDir()
	remote, work := filepath.Join(root, "remote.git"), filepath.Join(root, "work")
	run(t, root, "init", "-q", "--bare", "-b", "master", remote)
	run(t, root, "clone", "-q", remote, work)
	if err := os.WriteFile(filepath.Join(work, file), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, work, "add", file)
	run(t, work, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "start")
	run(t, work, "push", "-q", "origin", "HEAD:refs/heads/master")

	body, patches := generated, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var in map[string]string
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			body, patches = in["body"], patches+1
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "body": body, "created_at": "2026-02-03T04:05:06Z"})
	}))
	defer server.Close()
	o := options{api: server.URL, token: "t", tag: "v0.2.0", prBody: "x\n\n## Release notes\nA change.\n",
		dir: work, branch: "master", name: "bot", email: "bot@example.invalid"}
	for range 2 {
		if err := record(context.Background(), server.Client(), o); err != nil {
			t.Fatal(err)
		}
	}
	if patches != 1 {
		t.Errorf("the release was changed %d times", patches)
	}
	log := run(t, remote, "show", "master:"+file)
	if strings.Count(log, "## v0.2.0 - 2026-02-03") != 1 || !strings.Contains(log, "A change.") || !strings.Contains(log, "older") {
		t.Errorf("changelog:\n%s", log)
	}
	if n := strings.TrimSpace(run(t, remote, "rev-list", "--count", "master")); n != "2" {
		t.Errorf("%s commits", n)
	}
}
