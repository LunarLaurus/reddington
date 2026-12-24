package e2e

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/worker"
)

// axesSource contains one construct for every implemented solve axis. Each
// generator must find work in it; an empty shard would mean the profile is not
// actually wired to the worker.
const axesSource = `static const int LIMIT = 0x10;
static const int BASE = 42;
struct S { int field; };
static int pick(int a, int b) {
  return a;
}
int axes(int *a, int i, int n, struct S *p) {
  int v = a[i];
  int w = LIMIT;
  w = pick(w, n);
  while (w < n) {
    w++;
  }
  for (i = 0; i < n; i++) {
    v = v;
  }
  return p->field + v + w;
}
`

// dedicatedProofs names the generators that need a func-bytes project and so have their own end-to-end test.
var dedicatedProofs = map[string]string{
	"flags":  "TestFlagsGeneratorEndToEnd",
	"author": "TestAnAgentDrivesAFunctionThroughTheBridge",
	"seeds":  "TestSeedsGeneratorEndToEnd",
}

// TestEveryImplementedGeneratorHasAnEndToEndProof drives the real server
// router for every allowlisted generator: lease -> generate -> signed submit,
// and checks the authoritative ledger records the same generator. This is the
// proof that justifies each allowlist entry.
func TestEveryImplementedGeneratorHasAnEndToEndProof(t *testing.T) {
	gens := append([]string(nil), config.AllowedGenerators...)
	if len(gens) == 0 {
		t.Fatal("no allowlisted generators")
	}
	h := newHarness(t)
	f := newLoopFixtureWithGenerators(t, h, gens)
	axesPath := filepath.Join(f.treeDir, "src", "axes.c")
	if err := os.WriteFile(axesPath, []byte(axesSource), 0o644); err != nil {
		t.Fatalf("write axes: %v", err)
	}

	p := &project{id: f.projectID, hash: f.configHash, decl: f.decl, priv: f.priv}
	ctx := context.Background()
	for _, gen := range gens {
		t.Run(gen, func(t *testing.T) {
			if proof, ok := dedicatedProofs[gen]; ok {
				t.Skipf("%s works on one function of a func-bytes project, not on this ROM fixture; %s proves it", gen, proof)
			}
			res, err := worker.Run(ctx, f.workerOptionsFor(gen, nil))
			if err != nil {
				t.Fatalf("worker.Run(%s): %v", gen, err)
			}
			if res.Lease.Generator != gen {
				t.Fatalf("lease generator = %q, want %q", res.Lease.Generator, gen)
			}
			if len(res.Rows) == 0 {
				t.Fatalf("%s produced no rows from the axes fixture", gen)
			}
			if !res.Submitted || res.Accepted != len(res.Rows) {
				t.Fatalf("%s submission = %+v, want full acceptance", gen, res)
			}
			for _, row := range res.Rows {
				candidate, ok := res.Candidates[row.Key]
				if !ok {
					t.Fatalf("%s row %s has no local candidate", gen, row.Key)
				}
				if candidate.Kind != gen || !strings.HasPrefix(candidate.Name, gen+"-") {
					t.Fatalf("%s candidate = %+v, wrong kind/name", gen, candidate)
				}
			}
			var resultEvents int
			for _, ev := range h.ledger(t, p) {
				if ev.Kind != "result" || ev.JobKey != res.Lease.JobKey {
					continue
				}
				resultEvents++
				if ev.Generator != gen {
					t.Fatalf("ledger generator = %q, want %q", ev.Generator, gen)
				}
			}
			if resultEvents != len(res.Rows) {
				t.Fatalf("%s ledger result events = %d, want %d", gen, resultEvents, len(res.Rows))
			}
		})
	}
}
