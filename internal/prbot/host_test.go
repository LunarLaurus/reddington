package prbot

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const hostToken = "tok-secret-value"

var hostSHA = strings.Repeat("ab", 20)

// recorder serves canned answers by "METHOD path" and keeps what it was asked.
type recorder struct {
	mu       sync.Mutex
	answers  map[string]string
	statuses map[string]int
	seen     []seenRequest
}

type seenRequest struct {
	method, path, query, auth, accept string
	body                              string
}

func newHostServer(t *testing.T, answers map[string]string) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{answers: answers, statuses: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.seen = append(rec.seen, seenRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"),
			r.Header.Get("Accept"), string(raw)})
		key := r.Method + " " + r.URL.Path
		answer, status := rec.answers[key], rec.statuses[key]
		rec.mu.Unlock()
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func newHost(t *testing.T, forge string, srv *httptest.Server) *Host {
	t.Helper()
	h, err := NewHost(forge, srv.URL, hostToken)
	if err != nil {
		t.Fatal(err)
	}
	h.Client = srv.Client()
	return h
}

func TestGitHubCheckStateReadsTheCheckRunsOfTheHeadSha(t *testing.T) {
	runs := func(parts ...string) string {
		return `{"total_count":1,"check_runs":[` + strings.Join(parts, ",") + `]}`
	}
	run := func(name, status, conclusion string) string {
		return `{"name":"` + name + `","status":"` + status + `","conclusion":` + conclusion + `}`
	}
	cases := []struct {
		name string
		body string
		want CheckState
	}{
		{"no run yet is pending, never green", runs(), CheckPending},
		{"only other checks is pending", runs(run("lint", "completed", `"success"`)), CheckPending},
		{"a queued run is pending", runs(run("check", "queued", "null")), CheckPending},
		{"a run in progress is pending", runs(run("check", "in_progress", "null")), CheckPending},
		{"a completed success is green", runs(run("check", "completed", `"success"`)), CheckSuccess},
		{"the push run and the pull request run are both needed", runs(
			run("check", "completed", `"success"`), run("check", "in_progress", "null")), CheckPending},
		{"both runs green is green", runs(
			run("check", "completed", `"success"`), run("check", "completed", `"success"`)), CheckSuccess},
		{"one red run is red", runs(
			run("check", "completed", `"success"`), run("check", "completed", `"failure"`)), CheckFailure},
		{"a red run wins over a pending one", runs(
			run("check", "in_progress", "null"), run("check", "completed", `"failure"`)), CheckFailure},
		{"cancelled is red", runs(run("check", "completed", `"cancelled"`)), CheckFailure},
		{"timed out is red", runs(run("check", "completed", `"timed_out"`)), CheckFailure},
		{"skipped proves nothing, so it is red", runs(run("check", "completed", `"skipped"`)), CheckFailure},
		{"neutral proves nothing, so it is red", runs(run("check", "completed", `"neutral"`)), CheckFailure},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, rec := newHostServer(t, map[string]string{"GET /repos/o/r/commits/" + hostSHA + "/check-runs": c.body})
			got, err := newHost(t, ForgeGitHub, srv).CheckState(context.Background(), "o/r", hostSHA, "check")
			if err != nil || got != c.want {
				t.Fatalf("state = %v, %v; want %v", got, err, c.want)
			}
			first := rec.seen[0]
			if first.auth != "Bearer "+hostToken || !strings.Contains(first.accept, "github") ||
				!strings.Contains(first.query, "per_page=100") || !strings.Contains(first.query, "filter=all") {
				t.Fatalf("request = %+v", first)
			}
		})
	}
}

func TestGiteaCheckStateReadsTheCombinedStatusContexts(t *testing.T) {
	status := func(context, state string) string { return `{"context":"` + context + `","status":"` + state + `"}` }
	body := func(parts ...string) string {
		return `{"state":"pending","statuses":[` + strings.Join(parts, ",") + `]}`
	}
	cases := []struct {
		name string
		body string
		want CheckState
	}{
		{"no status is pending", body(), CheckPending},
		{"another context is pending", body(status("lint / lint (push)", "success")), CheckPending},
		{"the named job on push, green", body(status("check / check (push)", "success")), CheckSuccess},
		{"push and pull request, both green", body(status("check / check (push)", "success"),
			status("check / check (pull_request)", "success")), CheckSuccess},
		{"a pending context", body(status("check / check (push)", "pending")), CheckPending},
		{"a failure", body(status("check / check (push)", "failure")), CheckFailure},
		{"an error", body(status("check / check (pull_request)", "error")), CheckFailure},
		{"a warning proves nothing, so it is red", body(status("check / check (push)", "warning")), CheckFailure},
		{"the bare context name matches too", body(status("check", "success")), CheckSuccess},
		{"a job whose name only ends in the name does not match", body(status("check / precheck (push)", "success")), CheckPending},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, rec := newHostServer(t, map[string]string{"GET /repos/o/r/commits/" + hostSHA + "/status": c.body})
			got, err := newHost(t, ForgeGitea, srv).CheckState(context.Background(), "o/r", hostSHA, "check")
			if err != nil || got != c.want {
				t.Fatalf("state = %v, %v; want %v", got, err, c.want)
			}
			if rec.seen[0].auth != "Bearer "+hostToken {
				t.Fatalf("auth = %q", rec.seen[0].auth)
			}
		})
	}
}

func TestMergeUsesAMergeCommitAndTheCheckedSha(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{"PUT /repos/o/r/pulls/7/merge": `{"merged":true,"sha":"` + hostSHA + `"}`})
	if err := newHost(t, ForgeGitHub, srv).Merge(context.Background(), "o/r", 7, hostSHA, ""); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(rec.seen[0].body), &got); err != nil {
		t.Fatal(err)
	}
	if got["merge_method"] != "merge" || got["sha"] != hostSHA {
		t.Fatalf("body = %v", got)
	}

	srv, rec = newHostServer(t, map[string]string{"POST /repos/o/r/pulls/7/merge": ``})
	if err := newHost(t, ForgeGitea, srv).Merge(context.Background(), "o/r", 7, hostSHA, ""); err != nil {
		t.Fatal(err)
	}
	got = nil
	if err := json.Unmarshal([]byte(rec.seen[0].body), &got); err != nil {
		t.Fatal(err)
	}
	if got["Do"] != "merge" || got["head_commit_id"] != hostSHA {
		t.Fatalf("gitea body = %v", got)
	}
}

func TestMergeReportsAnUnmergeablePullRequestByStatusOnly(t *testing.T) {
	for _, status := range []int{http.StatusMethodNotAllowed, http.StatusConflict, http.StatusForbidden} {
		srv, rec := newHostServer(t, map[string]string{"PUT /repos/o/r/pulls/7/merge": "echo " + hostToken})
		rec.statuses["PUT /repos/o/r/pulls/7/merge"] = status
		err := newHost(t, ForgeGitHub, srv).Merge(context.Background(), "o/r", 7, hostSHA, "")
		var statusErr *StatusError
		if !errors.As(err, &statusErr) || statusErr.Status != status {
			t.Fatalf("status %d: error = %v", status, err)
		}
		if strings.Contains(err.Error(), hostToken) {
			t.Fatalf("the error carries the token: %v", err)
		}
	}
}

func TestMergeRefusesAGitHubAnswerThatDidNotMerge(t *testing.T) {
	srv, _ := newHostServer(t, map[string]string{"PUT /repos/o/r/pulls/7/merge": `{"merged":false,"message":"no"}`})
	if err := newHost(t, ForgeGitHub, srv).Merge(context.Background(), "o/r", 7, hostSHA, ""); err == nil {
		t.Fatal("a merge that answered merged:false was taken as done")
	}
}

func TestCommentPostsToTheIssueComments(t *testing.T) {
	for _, forge := range []string{ForgeGitHub, ForgeGitea} {
		srv, rec := newHostServer(t, map[string]string{"POST /repos/o/r/issues/7/comments": `{}`})
		if err := newHost(t, forge, srv).Comment(context.Background(), "o/r", 7, "one function left out"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(rec.seen[0].body, `"body":"one function left out"`) {
			t.Fatalf("%s body = %s", forge, rec.seen[0].body)
		}
	}
}

func TestHostFailsClosedOnBadInput(t *testing.T) {
	srv, rec := newHostServer(t, nil)
	h := newHost(t, ForgeGitHub, srv)
	ctx := context.Background()
	if _, err := h.CheckState(ctx, "o/r/x", hostSHA, "check"); err == nil {
		t.Error("a repo with three parts was accepted")
	}
	if _, err := h.CheckState(ctx, "o/r", "not-a-sha", "check"); err == nil {
		t.Error("a bad sha was accepted")
	}
	if _, err := h.CheckState(ctx, "o/r", hostSHA, ""); err == nil {
		t.Error("an empty check name was accepted")
	}
	if _, err := h.CheckState(ctx, "o/r", hostSHA, "bad\nname"); err == nil {
		t.Error("a check name with a newline was accepted")
	}
	if err := h.Merge(ctx, "o/r", 0, hostSHA, ""); err == nil {
		t.Error("pull request 0 was accepted")
	}
	if err := h.Comment(ctx, "o/r", 7, " "); err == nil {
		t.Error("an empty comment was accepted")
	}
	if len(rec.seen) != 0 {
		t.Fatalf("a bad request reached the host: %+v", rec.seen)
	}
	if _, err := NewHost("svn", srv.URL, hostToken); err == nil {
		t.Error("an unknown forge was accepted")
	}
	if _, err := NewHost(ForgeGitHub, "http://example.com", hostToken); err == nil {
		t.Error("a token was allowed to go over plain http to a remote host")
	}
	if _, err := NewHost(ForgeGitHub, srv.URL, ""); err == nil {
		t.Error("an empty token was accepted")
	}
}

func TestMergeTitleBecomesTheMergeCommitSubject(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{"PUT /repos/o/r/pulls/7/merge": `{"merged":true}`})
	if err := newHost(t, ForgeGitHub, srv).Merge(context.Background(), "o/r", 7, hostSHA, "feat: Match 4 functions"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.seen[0].body, `"commit_title":"feat: Match 4 functions"`) {
		t.Fatalf("body = %s", rec.seen[0].body)
	}
	srv, rec = newHostServer(t, map[string]string{"POST /repos/o/r/pulls/7/merge": ``})
	if err := newHost(t, ForgeGitea, srv).Merge(context.Background(), "o/r", 7, hostSHA, "feat: Match 4 functions"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.seen[0].body, `"MergeTitleField":"feat: Match 4 functions"`) ||
		!strings.Contains(rec.seen[0].body, `"merge_title_field":"feat: Match 4 functions"`) {
		t.Fatalf("gitea body = %s", rec.seen[0].body)
	}
	if err := newHost(t, ForgeGitHub, srv).Merge(context.Background(), "o/r", 7, hostSHA, "bad\ntitle"); err == nil {
		t.Fatal("a title with a line break was accepted")
	}
}
