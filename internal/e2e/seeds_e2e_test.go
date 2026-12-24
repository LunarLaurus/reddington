package e2e

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/worker"
)

// seedsOpenList names the fixture's function as open: the worker reads its code from the target through the gap.
const seedsOpenList = "[[function]]\nname = \"ww_00401000\"\nsource = \"src/ww_00401000.cpp\"\naddress = \"0x00401000\"\n" +
	"gap = 6\nsymbol = \"fn_00401000\"\n"

// TestSeedsGeneratorEndToEnd proves the "seeds" generator through the real server, the real gate binary and the stub
// compiler. The function at 0x401000 is open: the worker reads its six bytes (a call to 0x0043f799, then ret) from the
// target, the call reader writes the whole source file, and the stub reproduces the function only under -O1. The switch
// set comes from the project's matched list beside the config (-3 -O1), so the one candidate is claimed as a match.
func TestSeedsGeneratorEndToEnd(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := newFuncBytesFixtureOpen(t, h, []string{"seeds"}, funcBytesVerifyCommand, seedsOpenList)
	opts := f.options("seeds")
	opts.OpenList, opts.FunctionsFile = true, f.open
	res, err := worker.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if res.Lease.Generator != "seeds" || !res.Submitted || len(res.Rows) == 0 {
		t.Fatalf("lease generator %q, submitted %v, %d rows", res.Lease.Generator, res.Submitted, len(res.Rows))
	}
	matched := 0
	for _, row := range res.Rows {
		candidate := res.Candidates[row.Key]
		src := string(candidate.Files[fbSource])
		if candidate.Kind != "seeds" || len(candidate.Files) != 1 || !strings.HasPrefix(candidate.Name, "seeds:") {
			t.Fatalf("candidate %+v is not one seeds source file", candidate)
		}
		if !strings.HasPrefix(src, "// 0x00401000 MATCH flags=-3 -O1 size=6\n") {
			t.Errorf("%s header:\n%s", candidate.Name, src)
		}
		if row.Outcome == "match" {
			matched++
		}
	}
	if matched == 0 || len(res.MatchKeys) != matched {
		t.Fatalf("%d of %d rows matched (match keys %d), want the call reader's candidate claimed", matched, len(res.Rows),
			len(res.MatchKeys))
	}
}

// TestNoLeaseIsClaimedWhenTheSeedsGeneratorHasNoCandidates: the readers are run before the lease is requested. A function
// they offer nothing for (here its source already says MATCH) claims no lease, submits nothing and says why; the function
// is not left claimed for the lease's duration with nothing tried.
func TestNoLeaseIsClaimedWhenTheSeedsGeneratorHasNoCandidates(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixtureOpen(t, h, []string{"seeds"}, funcBytesVerifyCommand, seedsOpenList)
	matched := "// 0x00401000 MATCH flags=-3 -O1 size=6\n"
	if err := os.WriteFile(filepath.Join(f.treeDir, filepath.FromSlash(fbSource)), []byte(matched), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := f.options("seeds")
	opts.OpenList, opts.FunctionsFile = true, f.open
	before := len(h.srv.LedgerEvents(f.projectID))
	res, err := worker.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if res.Submitted || res.Lease.ID != "" || len(res.Candidates) != 0 || !strings.Contains(res.Why, "MATCH") {
		t.Fatalf("submitted %v, lease %q, %d candidates, why %q", res.Submitted, res.Lease.ID, len(res.Candidates), res.Why)
	}
	for _, ev := range h.srv.LedgerEvents(f.projectID)[before:] {
		t.Fatalf("the run left a ledger event: %+v", ev)
	}
}
