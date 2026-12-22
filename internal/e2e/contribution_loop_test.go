// Package e2e proves the real contribution loop: a worker claims a signed
// shard from the actual server router, generates permute candidates, submits
// compact signed rows, and a trusted processor gates and publishes an
// attributed dry-run PR. No fake handler and no real credential is used.
package e2e

import (
	"context"
	"errors"
	"strings"
	"testing"

	"reddington/internal/adapters/bh"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/shard"
	"reddington/internal/trusted"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

// TestWorkerContributionLoopEndToEnd is the happy path, in wire order:
// lease -> generate -> submit -> verify -> dry-run PR with Co-authored-by.
func TestWorkerContributionLoopEndToEnd(t *testing.T) {
	h := newHarness(t)
	f := newLoopFixture(t, h)
	ctx := context.Background()

	res, err := worker.Run(ctx, f.workerOptions(nil))
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if !res.Submitted || res.Accepted == 0 || res.Accepted != len(res.Rows) {
		t.Fatalf("submission = %+v (accepted %d, rows %d), want full acceptance", res, res.Accepted, len(res.Rows))
	}
	if res.ProjectID != f.projectID || res.ConfigHash != f.configHash {
		t.Fatalf("worker identity = %s/%s, want %s/%s", res.ProjectID, res.ConfigHash, f.projectID, f.configHash)
	}
	if res.Lease.Generator != "permute" || res.Lease.ShardCount != f.decl.Config.Work.ShardCount {
		t.Fatalf("lease = %+v, want permute with config shard count", res.Lease)
	}
	// The signature must verify against the key served inside the signed
	// manifest, not a key injected by the test into the worker.
	m := h.manifest(t, &project{id: f.projectID, hash: f.configHash, decl: f.decl, priv: f.priv})
	if m.ProjectID != f.projectID || m.ConfigHash != f.configHash {
		t.Fatalf("manifest identity = %s/%s", m.ProjectID, m.ConfigHash)
	}
	if err := verifySignedPayload(h, res.Lease, res.LeaseSignature); err != nil {
		t.Fatalf("signed lease from worker: %v", err)
	}

	// Every row is a hashed permute outcome; no file body travelled to the
	// server, and the score comes from the shared outcome helper.
	for _, row := range res.Rows {
		candidate, ok := res.Candidates[row.Key]
		if !ok {
			t.Fatalf("row %s has no local candidate", row.Key)
		}
		if candidate.Kind != "permute" || !strings.HasPrefix(candidate.Name, "permute-") {
			t.Fatalf("candidate %+v is not a permute candidate", candidate)
		}
		var file string
		for path := range candidate.Files {
			file = path
		}
		base, err := loadTreeForTest(f.treeDir)
		if err != nil {
			t.Fatal(err)
		}
		if row.Key != shard.CandidateKey(f.decl.Config.Work.Salt, candidate.Name, base, candidate.Files) {
			t.Fatalf("row %s key does not match shard.CandidateKey", row.Key)
		}
		want := bh.ScoreOutcome(row.Key, candidate.Name, base[file], candidate.Files[file])
		if row.Outcome != "scored" && row.Outcome != "match" {
			t.Fatalf("row %s outcome = %q", row.Key, row.Outcome)
		}
		if row.Outcome == "scored" && row.Score != want.Score {
			t.Fatalf("row %s score = %d, want %d", row.Key, row.Score, want.Score)
		}
	}
	if len(res.MatchKeys) != 1 {
		t.Fatalf("claimed match keys = %v, want exactly one", res.MatchKeys)
	}
	matchRow, ok := findRow(res.Rows, res.MatchKeys[0])
	if !ok || matchRow.Outcome != "match" {
		t.Fatalf("claimed row = %+v, want outcome match", matchRow)
	}

	// The server really accepted the signed rows: check the authoritative
	// ledger and metrics through the same httptest router.
	p := &project{id: f.projectID, hash: f.configHash, decl: f.decl, priv: f.priv}
	resultEvents := 0
	for _, ev := range h.ledger(t, p) {
		if ev.Kind == "result" && ev.JobKey == res.Lease.JobKey {
			resultEvents++
			if ev.Generator != res.Lease.Generator {
				t.Fatalf("ledger result event generator = %q, want %q", ev.Generator, res.Lease.Generator)
			}
		}
	}
	if resultEvents != len(res.Rows) {
		t.Fatalf("ledger result events = %d, want %d", resultEvents, len(res.Rows))
	}
	if metrics := h.metrics(t, p); len(metrics.Projects) != 1 || metrics.Projects[0].RowsAccepted != len(res.Rows) {
		t.Fatalf("metrics = %+v, want %d accepted rows", metrics, len(res.Rows))
	}

	// Trusted side: one authoritative gate run, then a dry-run PR.
	runner := &recordingRunner{}
	sink := &columnSink{}
	creator := &countingDryRun{}
	processor := trusted.New(verify.New(runner, nil), trusted.WithCreator(creator), trusted.WithSink(sink))
	out, err := processor.Process(ctx, f.decl.Config, f.treeDir, f.toolchainDir, f.submission(res, matchRow))
	if err != nil {
		t.Fatalf("trusted.Process: %v", err)
	}
	if !out.Verdict.Accepted || out.PR.URL == "" {
		t.Fatalf("processing result = %+v, want accepted verdict and PR", out)
	}
	if !strings.HasPrefix(out.PR.URL, prbot.DryRunBaseURL) {
		t.Fatalf("PR URL %q is not the dry-run URL", out.PR.URL)
	}
	if creator.calls != 1 || runner.calls != 1 {
		t.Fatalf("creator calls = %d, gate calls = %d, want 1 each", creator.calls, runner.calls)
	}
	for _, want := range []string{
		"Co-authored-by: Ada Lovelace <ada@example.org>",
		f.configHash,
		res.Lease.JobKey,
	} {
		if !strings.Contains(out.Body, want) {
			t.Fatalf("PR body missing %q:\n%s", want, out.Body)
		}
	}
	if !strings.Contains(creator.body, "Co-authored-by: Ada Lovelace <ada@example.org>") {
		t.Fatalf("PR creator received body without attribution: %s", creator.body)
	}
	if len(sink.rows) != 1 || sink.rows[0].Key != matchRow.Key {
		t.Fatalf("trusted result-row submission = %+v, want just the verified row", sink.rows)
	}
}

// TestFailingGateOpensNoPRAndSubmitsNoRow is the negative path. The
// authoritative gate fails, so the worker's submission gate drops every row
// (no POST /result), and the trusted processor opens no PR and forwards no
// result row.
func TestFailingGateOpensNoPRAndSubmitsNoRow(t *testing.T) {
	h := newHarness(t)
	f := newLoopFixture(t, h)
	ctx := context.Background()
	failing := &recordingRunner{err: errors.New("exit status 2")}

	res, err := worker.Run(ctx, f.workerOptions(f.gate(failing, "pre-submit-gate")))
	if err != nil {
		t.Fatalf("worker.Run with failing gate: %v", err)
	}
	if res.Submitted || res.Accepted != 0 || len(res.Rows) != 0 {
		t.Fatalf("result = %+v, want no rows submitted", res)
	}
	p := &project{id: f.projectID, hash: f.configHash, decl: f.decl, priv: f.priv}
	for _, ev := range h.ledger(t, p) {
		if ev.Kind == "result" {
			t.Fatalf("result row reached the server after a failed gate: %+v", ev)
		}
	}
	if metrics := h.metrics(t, p); metrics.TotalRows != 0 {
		t.Fatalf("server accepted %d rows after a failed gate", metrics.TotalRows)
	}

	// Feed one of the locally generated candidates to the trusted path even
	// though it was never submitted: attribution must still be refused.
	var key string
	for k := range res.Candidates {
		key = k
		break
	}
	if key == "" {
		t.Fatal("worker generated no candidate")
	}
	candidate := res.Candidates[key]
	sub := f.submission(res, protocol.ResultRow{
		Name: candidate.Name, Key: key, Outcome: "match",
	})
	sink := &columnSink{}
	creator := &countingDryRun{}
	processor := trusted.New(verify.New(failing, nil), trusted.WithCreator(creator), trusted.WithSink(sink))
	gateVerdicts := failing.calls
	out, err := processor.Process(ctx, f.decl.Config, f.treeDir, f.toolchainDir, sub)
	if err == nil {
		t.Fatalf("trusted.Process accepted a failed gate: %+v", out)
	}
	if !errors.Is(err, trusted.ErrNotVerified) {
		t.Fatalf("error = %v, want ErrNotVerified", err)
	}
	if out.Verdict.Accepted || out.PR.URL != "" {
		t.Fatalf("processing result = %+v, want rejected verdict and no PR", out)
	}
	if creator.calls != 0 {
		t.Fatalf("dry-run creator called %d times after a failed gate", creator.calls)
	}
	if len(sink.rows) != 0 {
		t.Fatalf("trusted path submitted %d result rows after a failed gate", len(sink.rows))
	}
	if failing.calls != gateVerdicts+1 {
		t.Fatalf("gate calls = %d, want one authoritative check", failing.calls-gateVerdicts)
	}
}

func loadTreeForTest(root string) (map[string][]byte, error) {
	return worker.LoadTree(root)
}

func findRow(rows []protocol.ResultRow, key string) (protocol.ResultRow, bool) {
	for _, row := range rows {
		if row.Key == key {
			return row, true
		}
	}
	return protocol.ResultRow{}, false
}
