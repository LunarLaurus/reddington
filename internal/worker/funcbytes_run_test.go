package worker

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/protocol"
)

// fakeScorer answers per candidate name.
type fakeScorer struct {
	byName map[string]engine.Outcome
	errOn  string
}

func (f fakeScorer) Score(_ context.Context, key string, _ map[string][]byte, c engine.Candidate) (engine.Outcome, error) {
	if c.Name == f.errOn {
		return engine.Outcome{}, errors.New("gate setup is broken")
	}
	out := f.byName[c.Name]
	out.Key, out.Name = key, c.Name
	return out, nil
}

func cands(names ...string) []engine.Candidate {
	out := make([]engine.Candidate, 0, len(names))
	for _, n := range names {
		out = append(out, engine.Candidate{Name: n, Kind: "flags", Files: map[string][]byte{"src/a.cpp": []byte(n)}})
	}
	return out
}

func TestOnlyCandidatesTheGateAcceptsAreClaimedAsMatches(t *testing.T) {
	scorer := fakeScorer{byName: map[string]engine.Outcome{
		"a": {Outcome: "scored", Score: 1}, "b": {Outcome: "match"}, "c": {Outcome: "build_error", BuildError: true},
	}}
	got, err := scoreAll(context.Background(), scorer, "salt", map[string][]byte{"src/a.cpp": []byte("base")},
		cands("a", "b", "c"), "hash", "id")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.entries) != 3 || len(got.matchKeys) != 1 {
		t.Fatalf("entries %d, match keys %v, want 3 rows and exactly one claimed match", len(got.entries), got.matchKeys)
	}
	for _, e := range got.entries {
		isMatch := e.row.Outcome == "match"
		if isMatch != (e.row.Name == "b") {
			t.Fatalf("row %s has outcome %q", e.row.Name, e.row.Outcome)
		}
	}
	if got.matchKeys[0] != rowKeyOf(got.entries, "b") {
		t.Fatalf("match key %s is not the key of row b", got.matchKeys[0])
	}
}

func TestWhenNothingMatchesNoMatchIsClaimed(t *testing.T) {
	scorer := fakeScorer{byName: map[string]engine.Outcome{"a": {Outcome: "scored", Score: 1}, "b": {Outcome: "scored", Score: 1}}}
	got, err := scoreAll(context.Background(), scorer, "salt", map[string][]byte{"src/a.cpp": []byte("base")},
		cands("a", "b"), "hash", "id")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.matchKeys) != 0 {
		t.Fatalf("match keys = %v, want none: the nearest candidate must not be promoted", got.matchKeys)
	}
	for _, e := range got.entries {
		if e.row.Outcome == "match" {
			t.Fatalf("row %s was relabelled a match", e.row.Name)
		}
	}
}

func TestAScorerErrorStopsTheRunInsteadOfBecomingARow(t *testing.T) {
	scorer := fakeScorer{errOn: "b", byName: map[string]engine.Outcome{}}
	if _, err := scoreAll(context.Background(), scorer, "salt", map[string][]byte{"src/a.cpp": []byte("x")},
		cands("a", "b"), "hash", "id"); err == nil {
		t.Fatal("a scorer failure was swallowed")
	}
}

func TestRowsCarryTheToolchainIdentity(t *testing.T) {
	scorer := fakeScorer{byName: map[string]engine.Outcome{"a": {Outcome: "scored"}}}
	got, err := scoreAll(context.Background(), scorer, "salt", map[string][]byte{"src/a.cpp": []byte("x")},
		cands("a"), "toolhash", "bcc-4.5")
	if err != nil {
		t.Fatal(err)
	}
	if r := got.entries[0].row; r.ToolchainHash != "toolhash" || r.CompilerID != "bcc-4.5" {
		t.Fatalf("row identity = %q / %q", r.ToolchainHash, r.CompilerID)
	}
}

func signedLease(t *testing.T, function string) (protocol.Lease, []byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lease := protocol.Lease{ID: "l1", ProjectID: "p", ConfigHash: "h", Generator: "flags", Function: function,
		ShardIndex: 0, ShardCount: 2, ExpiresAtUnix: time.Now().Add(time.Minute).Unix()}
	payload, err := protocol.CanonicalJSON(lease)
	if err != nil {
		t.Fatal(err)
	}
	return lease, ed25519.Sign(priv, payload), pub
}

func TestALeaseForADifferentFunctionIsRefused(t *testing.T) {
	lease, sig, pub := signedLease(t, "ww_0044081d")
	err := checkLease(lease, sig, pub, "p", "h", "flags", "ww_00433706")
	if err == nil || !strings.Contains(err.Error(), "function") {
		t.Fatalf("err = %v, want a function mismatch", err)
	}
}

func TestALeaseForTheRequestedFunctionIsAccepted(t *testing.T) {
	lease, sig, pub := signedLease(t, "ww_0044081d")
	if err := checkLease(lease, sig, pub, "p", "h", "flags", "ww_0044081d"); err != nil {
		t.Fatal(err)
	}
}

func TestALeaseThatNamesAFunctionNobodyAskedForIsRefused(t *testing.T) {
	lease, sig, pub := signedLease(t, "ww_0044081d")
	if err := checkLease(lease, sig, pub, "p", "h", "flags", ""); err == nil {
		t.Fatal("a lease for an unrequested function was accepted")
	}
}

func rowKeyOf(entries []entry, name string) string {
	for _, e := range entries {
		if e.row.Name == name {
			return e.row.Key
		}
	}
	return ""
}

func TestTheDefaultScorerRunsTheSamePinnedCommandAsTheVerifier(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --target {target} --function {function} --compiler-dir {compiler_dir}"
	s, err := defaultFuncBytesScorer(cfg, Options{Function: "ww_1", Target: "/t/W.EXE", CompilerDir: "/c/BC45"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Command != cfg.Build.VerifyCommand {
		t.Fatalf("command = %q, want the verify command %q", s.Command, cfg.Build.VerifyCommand)
	}
	want := map[string]string{"function": "ww_1", "target": "/t/W.EXE", "compiler_dir": "/c/BC45"}
	for k, v := range want {
		if s.Values[k] != v {
			t.Fatalf("value %s = %q, want %q", k, s.Values[k], v)
		}
	}
	if _, ok := s.Runner.(ExecRunner); !ok {
		t.Fatalf("runner = %T, want ExecRunner", s.Runner)
	}
}

func TestTheDefaultScorerNeedsTheTargetAndTheCompilerDirectory(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate {target}"
	for _, o := range []Options{
		{Function: "f", CompilerDir: "/c"}, {Function: "f", Target: "/t"}, {Target: "/t", CompilerDir: "/c"},
	} {
		if _, err := defaultFuncBytesScorer(cfg, o); err == nil {
			t.Fatalf("options %+v were accepted", o)
		}
	}
}
