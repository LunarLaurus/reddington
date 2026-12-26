package e2e

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/worker"
)

// TestPermuteOfOneFunctionEndToEnd proves the "permute" generator of an x86 project through the real server, the real gate
// binary and the stub compiler, which reproduces the function only from a source that declares b before a.
func TestPermuteOfOneFunctionEndToEnd(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixture(t, h, []string{"permute"}, funcBytesVerifyCommand)
	res, err := worker.Run(context.Background(), f.options("permute"))
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if res.Lease.Generator != "permute" || !res.Submitted || len(res.Rows) == 0 {
		t.Fatalf("lease generator %q, submitted %v, %d rows (%s)", res.Lease.Generator, res.Submitted, len(res.Rows), res.Why)
	}
	matched := 0
	for _, row := range res.Rows {
		c := res.Candidates[row.Key]
		src := string(c.Files[fbSource])
		if c.Kind != "permute" || len(c.Files) != 1 || !strings.HasPrefix(src, "// 0x00401000 OPEN flags=-3 size=6\n") {
			t.Fatalf("candidate %s is not one source of the function:\n%s", c.Name, src)
		}
		if row.Outcome == "match" {
			matched++
			if strings.Index(src, "int b") > strings.Index(src, "int a") {
				t.Errorf("%s was claimed as a match:\n%s", c.Name, src)
			}
		}
	}
	if matched == 0 || len(res.MatchKeys) != matched {
		t.Fatalf("%d of %d rows matched (match keys %d)", matched, len(res.Rows), len(res.MatchKeys))
	}
}
