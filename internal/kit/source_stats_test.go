package kit

import (
	"strings"
	"testing"
	"time"

	"reddington/internal/protocol"
)

func TestOnlyAVerifiedMatchClosesAFunction(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	ledger := &fakeLedger{}
	src := NewSource(ledger)
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	page0, v0, _ := src.Page("kit-project")
	if !strings.Contains(page0, progress(0, 0, 0, 2)) {
		t.Fatalf("page = %q", page0)
	}

	// A claim does not close anything: the function stays open and is shown as claimed.
	ledger.match("kit-project", hash, "fn_a")
	page1, v1, _ := src.Page("kit-project")
	if !strings.Contains(page1, progress(0, 0, 1, 2)) || v1 == v0 {
		t.Fatalf("after a claim: %q", page1)
	}

	// The trusted verifier's event closes it.
	ledger.verify("kit-project", hash, "fn_a")
	page2, v2, _ := src.Page("kit-project")
	if !strings.Contains(page2, progress(1, 6, 0, 1)) || v2 == v1 {
		t.Fatalf("after the verifier: %q", page2)
	}

	// Verification of the same function again, a function the list does not know, another project and another generation
	// change nothing.
	ledger.verify("kit-project", hash, "fn_a")
	ledger.verify("kit-project", hash, "fn_unknown")
	ledger.verify("other-project", hash, "fn_b")
	ledger.verify("kit-project", strings.Repeat("9", 64), "fn_b")
	if _, v, _ := src.Page("kit-project"); v != v2 {
		t.Fatal("events that change nothing moved the version")
	}
}

func TestAClaimThatIsNeverVerifiedLapsesAndTheFunctionIsOpenAgain(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	ledger := &fakeLedger{}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	src := NewSource(ledger)
	src.Now = func() time.Time { return now }
	src.ClaimTTL = 48 * time.Hour
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	ledger.matchAt("kit-project", hash, "fn_a", now.Add(-47*time.Hour))
	ledger.matchAt("kit-project", hash, "fn_b", now.Add(-49*time.Hour))
	page, _, _ := src.Page("kit-project")
	if !strings.Contains(page, progress(0, 0, 1, 2)) {
		t.Fatalf("one fresh claim, one lapsed: %q", page)
	}
	bands, _ := src.Bands("kit-project")
	if len(bands.Bands) != 1 || bands.Bands[0].Claimed != 1 || bands.Bands[0].Open != 2 || bands.Bands[0].Matched != 0 {
		t.Fatalf("bands = %+v", bands)
	}
	// Time passes: the fresh claim lapses too.
	now = now.Add(2 * time.Hour)
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(0, 0, 0, 2)) {
		t.Fatalf("after both lapsed: %q", page)
	}
	// A lapsed claim that the verifier confirms later still counts.
	ledger.verify("kit-project", hash, "fn_b")
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(1, 10, 0, 1)) {
		t.Fatalf("a late verification: %q", page)
	}
}

func TestALeaseOnlyShowsAsClaimedWhileItIsLive(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	ledger := &fakeLedger{}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	src := NewSource(ledger)
	src.Now = func() time.Time { return now }
	src.LeaseTTL = 10 * time.Minute
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	ledger.events = append(ledger.events, protocol.LedgerEvent{Kind: "lease", ProjectID: "kit-project", ConfigHash: hash, Detail: "0 fn_a", TSUnix: now.Add(-5 * time.Minute).Unix()})
	ledger.events = append(ledger.events, protocol.LedgerEvent{Kind: "lease", ProjectID: "kit-project", ConfigHash: hash, Detail: "0 fn_c", TSUnix: now.Add(-20 * time.Minute).Unix()})
	bands, _ := src.Bands("kit-project")
	var claimed int
	for _, b := range bands.Bands {
		claimed += b.Claimed
	}
	if claimed != 1 {
		t.Fatalf("claimed = %d (bands %+v): want only the lease inside its TTL", claimed, bands)
	}
}
