package landing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/protocol"
	"reddington/internal/server"
)

func TestServerLedgerSignsTheBaseClaimWithTheVerifierKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var got server.BaseRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/base" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		_, _ = w.Write([]byte(`{"recorded":true,"base":"x"}`))
	}))
	defer srv.Close()
	hash, commit := strings.Repeat("a", 64), strings.Repeat("c", 40)
	sink := &ServerLedger{URL: srv.URL, Project: "demo", ConfigHash: hash, Key: priv, Client: srv.Client()}
	if err := sink.ReportBase(context.Background(), commit); err != nil {
		t.Fatal(err)
	}
	if want := (protocol.BaseClaim{Project: "demo", Hash: hash, Commit: commit}); got.Claim != want {
		t.Fatalf("claim = %+v", got.Claim)
	}
	payload, err := protocol.CanonicalJSON(got.Claim)
	if err != nil || !ed25519.Verify(pub, payload, got.Signature) {
		t.Fatalf("the signature does not verify under the verifier key: %v", err)
	}
}

func TestServerLedgerNamesTheCodeAndReasonOfARefusedBaseAndNothingElse(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":"lists_invalid","reason":"work.open: does not match\u001b[31m its pin","extra":"secret-body"}`))
	}))
	defer srv.Close()
	sink := &ServerLedger{URL: srv.URL, Project: "demo", ConfigHash: strings.Repeat("a", 64), Key: priv, Client: srv.Client()}
	err := sink.ReportBase(context.Background(), strings.Repeat("c", 40))
	if err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), "lists_invalid") ||
		!strings.Contains(err.Error(), "does not match[31m its pin") || strings.Contains(err.Error(), "secret-body") ||
		strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("error = %q", err)
	}
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	down.Close()
	sink.URL, sink.Client = down.URL, down.Client()
	if err := sink.ReportBase(context.Background(), strings.Repeat("c", 40)); err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Fatalf("an unreachable coordinator: %v", err)
	}
}

func TestMergeCommitFindsTheMergeOfThePullRequestsHead(t *testing.T) {
	isolateGit(t)
	remote := remoteWith(t, map[string]string{"STATUS.md": "one\n"})
	repo := newRepo(t, remote)
	ctx := context.Background()
	base, err := repo.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(t.TempDir(), "work")
	git(t, filepath.Dir(work), "clone", "-q", remote, work)
	git(t, work, "checkout", "-q", "-b", "pr")
	write(t, filepath.Join(work, "src", "a.cpp"), "a\n")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "feat: the pull request")
	head := git(t, work, "rev-parse", "HEAD")
	git(t, work, "push", "-q", "origin", "pr")
	if _, err := repo.MergeCommit(ctx, base, head); err == nil {
		t.Fatal("a head that is not merged has a merge commit")
	}
	git(t, work, "checkout", "-q", "main")
	git(t, work, "merge", "-q", "--no-ff", "-m", "Merge pull request", head)
	merge := git(t, work, "rev-parse", "HEAD")
	git(t, work, "push", "-q", "origin", "main")
	// Another change lands on main after the merge: the answer is still the merge commit, not the tip.
	write(t, filepath.Join(work, "STATUS.md"), "two\n")
	git(t, work, "commit", "-q", "-am", "chore: later")
	git(t, work, "push", "-q", "origin", "main")

	got, err := repo.MergeCommit(ctx, base, head)
	if err != nil || got != merge {
		t.Fatalf("MergeCommit = %q, %v; want %s", got, err, merge)
	}
	if _, err := repo.MergeCommit(ctx, "main", head); err == nil {
		t.Fatal("a name was accepted for a commit id")
	}
}

// mergingForge merges the pull request in the remote for real, with a merge commit, as the forge does.
type mergingForge struct {
	*fakeForge
	t *testing.T
}

func (m *mergingForge) Merge(ctx context.Context, repo string, number int, sha, title string) error {
	if err := m.fakeForge.Merge(ctx, repo, number, sha, title); err != nil {
		return err
	}
	work := filepath.Join(m.t.TempDir(), "merge")
	git(m.t, filepath.Dir(work), "clone", "-q", m.remote, work)
	git(m.t, work, "merge", "-q", "--no-ff", "-m", title, sha)
	git(m.t, work, "push", "-q", "origin", "main")
	return nil
}

// baseLedger is the fake ledger that also takes the base commit.
type baseLedger struct {
	fakeLedger
	commits []string
	err     error
}

func (l *baseLedger) ReportBase(_ context.Context, commit string) error {
	l.commits = append(l.commits, commit)
	return l.err
}

func TestALandingTellsTheLedgerItsMergeCommit(t *testing.T) {
	f := newLandFixture(t)
	ledger := &baseLedger{}
	f.deps.Ledger = ledger
	f.deps.Forge = &mergingForge{fakeForge: f.forge, t: t}
	rep, err := Land(context.Background(), f.opts, f.deps, f.batch(2, nil))
	if err != nil {
		t.Fatal(err)
	}
	tip := git(t, f.remote, "rev-parse", "main")
	if !rep.Merged || rep.MergeCommit != tip || len(ledger.commits) != 1 || ledger.commits[0] != tip || rep.BaseError != "" {
		t.Fatalf("report = %+v, ledger told %v, remote tip %s", rep, ledger.commits, tip)
	}
	if parents := strings.Fields(git(t, f.remote, "rev-list", "--parents", "-n", "1", tip)); len(parents) != 3 || parents[2] != rep.HeadSHA {
		t.Fatalf("the reported commit is not the merge of the head %s: %v", rep.HeadSHA, parents)
	}
}

func TestAFailedBaseReportAfterTheMergeIsAnErrorThatSaysSo(t *testing.T) {
	f := newLandFixture(t)
	ledger := &baseLedger{err: errors.New("landing: POST /base: status 409: not_a_descendant")}
	f.deps.Ledger = ledger
	f.deps.Forge = &mergingForge{fakeForge: f.forge, t: t}
	rep, err := Land(context.Background(), f.opts, f.deps, f.batch(2, nil))
	if err == nil || !strings.Contains(err.Error(), "is merged, but the coordinator's base commit was not moved") ||
		!strings.Contains(err.Error(), "not_a_descendant") {
		t.Fatalf("error = %v", err)
	}
	if !rep.Merged || rep.MergeCommit == "" || !strings.Contains(rep.BaseError, "not_a_descendant") {
		t.Fatalf("report = %+v", rep)
	}
}

func TestAMergeThatLeavesNoMergeCommitIsReportedAsAFailureToFindIt(t *testing.T) {
	f := newLandFixture(t)
	ledger := &baseLedger{}
	f.deps.Ledger = ledger // the plain fake forge records a merge and leaves the remote alone
	rep, err := Land(context.Background(), f.opts, f.deps, f.batch(2, nil))
	if err == nil || !strings.Contains(err.Error(), "no merge commit") || len(ledger.commits) != 0 || !rep.Merged || rep.BaseError == "" {
		t.Fatalf("report = %+v, error = %v, ledger told %v", rep, err, ledger.commits)
	}
}
