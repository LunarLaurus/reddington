// Package e2e proves the full Reddington loop using configuration only: two
// independently declared projects are registered, served, sharded, gated and
// attributed without any project-specific source code.
package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/onboarding"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/shard"
	"reddington/internal/verify"
)

// Both fixtures are real files in the repository. The second one is the
// "new project by config only" declaration: a different repo, ROM, toolchain
// and shard geometry, with no Reddington source change.
func loadBothProjects(t *testing.T) []*onboarding.Project {
	t.Helper()
	root := repoRoot(t)
	return []*onboarding.Project{
		mustLoadProject(t, filepath.Join(root, "internal", "config", "testdata", "body-harvest.toml")),
		mustLoadProject(t, filepath.Join(root, "testdata", "configs", "second-project.example.toml")),
	}
}

func TestBothProjectsOnboardFromConfigOnly(t *testing.T) {
	projects := loadBothProjects(t)
	if len(projects) != 2 {
		t.Fatalf("loaded %d projects, want 2", len(projects))
	}
	a, b := projects[0], projects[1]

	if a.Config.Project.ID == "" || b.Config.Project.ID == "" {
		t.Fatal("config declared an empty project id")
	}
	if a.Config.Project.ID == b.Config.Project.ID {
		t.Fatalf("both configs declare the same id %q", a.Config.Project.ID)
	}
	if a.ProjectID == b.ProjectID {
		t.Fatalf("both configs derive the same canonical id %q", a.ProjectID)
	}
	if a.ConfigHash == b.ConfigHash {
		t.Fatalf("both configs have the same hash %q", a.ConfigHash)
	}
	for _, p := range projects {
		if _, err := hex.DecodeString(p.ConfigHash); err != nil || len(p.ConfigHash) != 64 {
			t.Fatalf("project %s config hash %q is not sha256 hex", p.ProjectID, p.ConfigHash)
		}
	}

	// The second project is genuinely different along every axis that used to
	// require a code change: ROM, compiler directory, coordinator and sharding.
	if a.Config.ROM.Name == b.Config.ROM.Name {
		t.Fatal("second project reused the first ROM")
	}
	if a.Config.Toolchain.CompilerDir == b.Config.Toolchain.CompilerDir {
		t.Fatal("second project reused the first compiler directory")
	}
	if a.Config.Server.URL == b.Config.Server.URL {
		t.Fatal("second project reused the first coordinator")
	}
	if a.Config.Work.ShardCount == b.Config.Work.ShardCount {
		t.Fatal("second project reused the first shard count")
	}
	for _, p := range projects {
		if p.Config.Build.VerifyCommand == "" {
			t.Fatalf("project %s declared no verify command", p.ProjectID)
		}
	}
}

// The canonical id computed from a config must be usable as the server's
// registration key. A grammar mismatch here would silently split the client
// and server namespaces for the same project generation.
func TestDerivedProjectIDIsServerCompatible(t *testing.T) {
	h := newHarness(t)
	for _, p := range loadBothProjects(t) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.srv.Register(p.ProjectID, p.ConfigHash, p.Config.Project.Repo,
			p.Config.Project.BaseCommit, pub); err != nil {
			t.Fatalf("derived project id %q rejected by registry: %v", p.ProjectID, err)
		}
	}
}

func TestManifestSignedForBothProjects(t *testing.T) {
	h := newHarness(t)
	projects := loadBothProjects(t)
	for _, decl := range projects {
		h.register(t, decl)
	}

	for _, decl := range projects {
		t.Run(decl.Config.Project.ID, func(t *testing.T) {
			p := h.projectOf(t, decl)
			m := h.manifest(t, p)

			if m.ProjectID != p.id || m.ConfigHash != p.hash {
				t.Fatalf("manifest identity = %s/%s, want %s/%s", m.ProjectID, m.ConfigHash, p.id, p.hash)
			}
			if m.Repo != p.decl.Config.Project.Repo || m.BaseCommit != p.decl.Config.Project.BaseCommit {
				t.Fatalf("manifest pin = %q/%q, want %q/%q", m.Repo, m.BaseCommit,
					p.decl.Config.Project.Repo, p.decl.Config.Project.BaseCommit)
			}
			if m.ShardCount <= 0 {
				t.Fatalf("manifest shard count = %d, want > 0", m.ShardCount)
			}
			if want := base64PublicKey(h.signer.PublicKey()); m.ServerPublicKey != want {
				t.Fatalf("manifest server key = %q, want %q", m.ServerPublicKey, want)
			}

			// Verification is against the server's public key, not a key the
			// test smuggles in, and a tampered envelope must be rejected.
			env := h.manifestEnvelope(t, p)
			bad := protocol.SignedEnvelope{Payload: env.Payload, Signature: append([]byte(nil), env.Signature...)}
			bad.Signature[0] ^= 0x01
			if _, err := protocol.VerifyEnvelope(h.signer.PublicKey(), bad); err == nil {
				t.Fatal("tampered manifest envelope verified")
			}
		})
	}
}

func TestManifestUnregisteredProjectIsRejected(t *testing.T) {
	h := newHarness(t)
	p := h.register(t, loadBothProjects(t)[0])
	unknown := "unregistered-project"
	rec := h.get(t, "/manifest?project="+unknown+"&hash="+p.hash)
	if rec.Code != 404 {
		t.Fatalf("GET /manifest for unknown project = %d, want 404; body %s", rec.Code, rec.Body.String())
	}
}

// TestLeaseResultLoopForBothProjects runs the identical code path for both
// declarations. No branch depends on which project is being onboarded: the
// second project is proven by config alone.
func TestLeaseResultLoopForBothProjects(t *testing.T) {
	h := newHarness(t)
	projects := loadBothProjects(t)
	for _, decl := range projects {
		h.register(t, decl)
	}

	for _, decl := range projects {
		t.Run(decl.Config.Project.ID, func(t *testing.T) {
			p := h.projectOf(t, decl)
			h.manifest(t, p)

			lease := h.claim(t, p, "permute")
			if lease.Lease.ProjectID != p.id || lease.Lease.ConfigHash != p.hash {
				t.Fatalf("lease identity = %s/%s, want %s/%s", lease.Lease.ProjectID, lease.Lease.ConfigHash, p.id, p.hash)
			}
			if lease.Lease.ShardCount != decl.Config.Work.ShardCount {
				t.Fatalf("lease shard count = %d, want config %d", lease.Lease.ShardCount, decl.Config.Work.ShardCount)
			}
			if err := verifySignedPayload(h, lease.Lease, lease.Signature); err != nil {
				t.Fatalf("lease signature: %v", err)
			}

			rows := h.rowsForShard(t, p, lease)
			if len(rows) == 0 {
				t.Fatal("shard partition produced no rows")
			}

			// Every row key is derived from the deterministic shard position,
			// then round-tripped through the compact JSONL row writer.
			positions, err := shard.ShardIndexes(16, lease.Lease.ShardIndex, lease.Lease.ShardCount)
			if err != nil {
				t.Fatalf("ShardIndexes: %v", err)
			}
			if len(positions) != len(rows) {
				t.Fatalf("got %d rows for %d shard positions", len(rows), len(positions))
			}

			accepted := h.submit(t, p, lease, rows)
			if accepted.Accepted != len(rows) {
				t.Fatalf("accepted = %d, want %d", accepted.Accepted, len(rows))
			}
			dup := h.resubmit(t, p, lease, rows)
			if dup.Code != 409 || !dup.Body.Duplicate || dup.Body.Accepted != 0 {
				t.Fatalf("duplicate response = %+v, want 409 with Duplicate and 0 accepted", dup)
			}

			events := h.ledger(t, p)
			found := 0
			for _, ev := range events {
				if ev.Kind == "result" && ev.JobKey == lease.Lease.JobKey {
					found++
				}
			}
			if found != len(rows) {
				t.Fatalf("ledger has %d result events for job %s, want %d", found, lease.Lease.JobKey, len(rows))
			}
			metrics := h.metrics(t, p)
			if len(metrics.Projects) != 1 || metrics.Projects[0].RowsAccepted != len(rows) {
				t.Fatalf("metrics = %+v, want one project with %d accepted rows", metrics.Projects, len(rows))
			}
			if metrics.Projects[0].ProjectID != p.id || metrics.Projects[0].ConfigHash != p.hash {
				t.Fatalf("metrics identity = %+v", metrics.Projects[0])
			}
		})
	}
}

// TestProjectIsolation proves a lease, result and ledger entry belonging to
// project A never leaks into project B's view of the same server.
func TestProjectIsolation(t *testing.T) {
	h := newHarness(t)
	decls := loadBothProjects(t)
	aDecl, bDecl := decls[0], decls[1]
	a := h.register(t, aDecl)
	b := h.register(t, bDecl)

	aLease := h.claim(t, a, "permute")
	aRows := h.rowsForShard(t, a, aLease)
	h.submit(t, a, aLease, aRows)

	found := false
	for _, ev := range h.ledger(t, a) {
		if ev.JobKey == aLease.Lease.JobKey && (ev.Kind == "lease" || ev.Kind == "result") {
			found = true
		}
	}
	if !found {
		t.Fatal("project A lease/result missing from A ledger")
	}
	for _, ev := range h.ledger(t, b) {
		if ev.ProjectID == a.id || ev.JobKey == aLease.Lease.JobKey {
			t.Fatalf("project A event leaked into B ledger: %+v", ev)
		}
	}
	if m := h.metrics(t, b); len(m.Projects) != 0 || m.TotalRows != 0 {
		t.Fatalf("project B metrics include A's work: %+v", m)
	}
	if m := h.metrics(t, a); len(m.Projects) != 1 || m.TotalRows != len(aRows) {
		t.Fatalf("project A metrics missing its own work: %+v", m)
	}

	// The reverse direction: B's loop must not contaminate A either.
	bLease := h.claim(t, b, "permute")
	bRows := h.rowsForShard(t, b, bLease)
	h.submit(t, b, bLease, bRows)
	for _, ev := range h.ledger(t, a) {
		if ev.ProjectID == b.id || ev.JobKey == bLease.Lease.JobKey {
			t.Fatalf("project B event leaked into A ledger: %+v", ev)
		}
	}
	for _, ev := range h.ledger(t, b) {
		if ev.ProjectID == a.id || ev.JobKey == aLease.Lease.JobKey {
			t.Fatalf("project A event appeared in B ledger after B's loop: %+v", ev)
		}
	}
	ma, mb := h.metrics(t, a), h.metrics(t, b)
	if ma.TotalRows != len(aRows) || mb.TotalRows != len(bRows) {
		t.Fatalf("metrics crossed projects: A=%+v B=%+v", ma, mb)
	}
}

func TestVerifiedMatchProducesAttributedBody(t *testing.T) {
	h := newHarness(t)
	p := h.register(t, loadBothProjects(t)[0])
	lease := h.claim(t, p, "permute")
	rows := h.rowsForShard(t, p, lease)
	if len(rows) == 0 {
		t.Fatal("claimed shard produced no match row to gate")
	}
	baseDir, toolchainDir := verificationTree(t)
	in := verificationInput(t, p, lease, rows[0], baseDir, toolchainDir)

	identity := attribution.Identity{Name: "Ada Lovelace", Email: "ada@example.org", Login: "ada"}
	runner := &recordingRunner{}
	v := verify.New(runner, nil)
	verdict, err := v.Verify(in)
	if err != nil || !verdict.Accepted {
		t.Fatalf("verdict = %+v, err = %v, want accepted", verdict, err)
	}
	if runner.calls != 1 || runner.commands[0] != p.decl.Config.Build.VerifyCommand {
		t.Fatalf("verify runner calls = %d, commands = %v; want config command %q",
			runner.calls, runner.commands, p.decl.Config.Build.VerifyCommand)
	}
	if runner.dirs[0] == baseDir {
		t.Fatal("verification ran in the contributor tree instead of a clean scratch tree")
	}

	body, err := prbot.New(v).Prepare(in, identity)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	for _, want := range []string{
		"Co-authored-by: Ada Lovelace <ada@example.org>",
		p.hash,
		p.id,
		lease.Lease.JobKey,
		"Verified result rows: 1",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("PR body missing %q:\n%s", want, body)
		}
	}

	// The same claimed row must be refused when the pinned command fails:
	// attribution is not available just because a contributor says "match".
	rejected := &recordingRunner{err: errors.New("exit status 2")}
	rv := verify.New(rejected, nil)
	badVerdict, err := rv.Verify(in)
	if err != nil || badVerdict.Accepted {
		t.Fatalf("failing runner verdict = %+v, err = %v, want rejected", badVerdict, err)
	}
	if body, err := prbot.New(rv).Prepare(in, identity); err == nil || body != "" {
		t.Fatalf("Prepare with failing gate = %q, %v; want error and empty body", body, err)
	}
}

// The gate must stop PR creation, not just body preparation. A dry-run creator
// gives an observable, network-free proof of the full publish path.
func TestVerifiedMatchOpensAttributedPR(t *testing.T) {
	h := newHarness(t)
	p := h.register(t, loadBothProjects(t)[0])
	lease := h.claim(t, p, "permute")
	rows := h.rowsForShard(t, p, lease)
	if len(rows) == 0 {
		t.Fatal("claimed shard produced no match row to gate")
	}
	baseDir, toolchainDir := verificationTree(t)
	in := verificationInput(t, p, lease, rows[0], baseDir, toolchainDir)
	identity := attribution.Identity{Name: "Ada Lovelace", Email: "ada@example.org", Login: "ada"}
	opts := prbot.CreateOptions{
		Repo: "example/repo", Base: "master", Head: "reddington/job-1", Title: "Reddington: verified match",
	}

	creator := &countingDryRun{}
	result, err := prbot.Publish(context.Background(), prbot.New(verify.New(&recordingRunner{}, nil)), creator, in, identity, opts)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if result.Number != 1 || result.URL == "" || creator.calls != 1 {
		t.Fatalf("result = %+v, calls = %d", result, creator.calls)
	}
	if !strings.Contains(creator.body, "Co-authored-by: Ada Lovelace <ada@example.org>") || !strings.Contains(creator.body, p.hash) {
		t.Fatalf("PR body missing attribution or provenance: %s", creator.body)
	}

	failing := &countingDryRun{}
	rv := verify.New(&recordingRunner{err: errors.New("exit status 2")}, nil)
	if _, err := prbot.Publish(context.Background(), prbot.New(rv), failing, in, identity, opts); err == nil {
		t.Fatal("PR opened for a failed authoritative gate")
	}
	if failing.calls != 0 {
		t.Fatalf("dry-run creator called %d times after failed gate", failing.calls)
	}
}

type countingDryRun struct {
	calls int
	body  string
}

func (c *countingDryRun) Create(ctx context.Context, opts prbot.CreateOptions) (prbot.CreateResult, error) {
	c.calls++
	c.body = opts.Body
	return prbot.DryRunCreator{}.Create(ctx, opts)
}
