package e2e

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/engine"
	"reddington/internal/protocol"
	"reddington/internal/worker"
)

// funcBytesVerifyCommand is the pinned verify command of a func-bytes project: the function list, its served digest and the
// runner come from outside the scratch tree, and --strict-paths makes the gate refuse a list that lies inside it.
const funcBytesVerifyCommand = "{gate} --target {target} --function {function} --compiler-dir {compiler_dir} " +
	"--functions {functions} --functions-sha256 {functions_sha256} --runner {runner} --strict-paths --symbols-from-names " +
	"--flags-from-header"

func TestWorkerRefusesATargetThatIsNotThePinnedExecutable(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand)
	other := filepath.Join(t.TempDir(), "WIDGET.EXE")
	if err := os.WriteFile(other, x86fixture.PE(0x400000, []byte{0xc3}), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := f.options("flags")
	opts.Target = other
	_, err := worker.Run(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") || !strings.Contains(err.Error(), "[target]") {
		t.Fatalf("err = %v, want a refusal that names the target pin", err)
	}
}

// TestFlagsGeneratorEndToEnd proves the "flags" generator through the real server, the real gate binary and a stub compiler
// that reproduces the function only when -O1 is on its command line: exactly the sets with -O1 are claimed as matches.
func TestFlagsGeneratorEndToEnd(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	// The project's matched list uses six switch sets (the fixture function's "-3 -O1" and five more): the generator tries
	// exactly those, so the sets come from the project and not from a fixed Borland list.
	f := newFuncBytesFixtureSets(t, h, []string{"flags"}, funcBytesVerifyCommand,
		borlandFiveMoreSets)
	res, err := worker.Run(context.Background(), f.options("flags"))
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	// The header says flags=-3, so that set is not proposed again: five candidates remain.
	if !res.Submitted || len(res.Rows) != 5 {
		t.Fatalf("submitted %v, %d rows, want 5", res.Submitted, len(res.Rows))
	}
	matched := map[string]bool{}
	for _, row := range res.Rows {
		candidate := res.Candidates[row.Key]
		if candidate.Kind != "flags" || len(candidate.Files) != 1 || candidate.Files[fbSource] == nil {
			t.Fatalf("candidate %+v is not a header edit of %s", candidate, fbSource)
		}
		if set, ok, err := gate.HeaderFlags(candidate.Files[fbSource], "omf"); err != nil || !ok || "flags:"+set != candidate.Name {
			t.Fatalf("%s: the edited header reads back as %q, %v, %v", candidate.Name, set, ok, err)
		}
		switch {
		case row.Outcome == "match":
			matched[candidate.Name] = true
		case row.Outcome != "scored":
			t.Errorf("%s has outcome %q", candidate.Name, row.Outcome)
		case row.Score < 1 || row.Score >= 1<<62:
			// The score came from the real gate's DISTANCE field through the real runner: an unreadable line would score 1<<62.
			t.Errorf("%s scored %d, want a readable distance above 0 and below the unreadable score", candidate.Name, row.Score)
		}
	}
	want := map[string]bool{"flags:-3 -O1": true, "flags:-3 -O1 -r-": true}
	if len(matched) != 2 || !matched["flags:-3 -O1"] || !matched["flags:-3 -O1 -r-"] || len(res.MatchKeys) != 2 {
		t.Fatalf("matched %v (match keys %d), want exactly %v", matched, len(res.MatchKeys), want)
	}
}

// baseRecorder wraps a scorer and remembers the base tree it was handed.
type baseRecorder struct {
	inner worker.Scorer
	base  map[string][]byte
}

func (r *baseRecorder) Score(ctx context.Context, key string, base map[string][]byte, c engine.Candidate) (engine.Outcome, error) {
	r.base = base
	return r.inner.Score(ctx, key, base, c)
}

// A fresh clone holds far more than one function's job needs: the kit, tests, tools, docs. A func-bytes run must hand the
// scorer only the scope (src/, include/ and the declared source), so a forbidden token somewhere in the kit cannot refuse
// every candidate of every function.
func TestAFuncBytesRunSeesOnlyTheScopeOfTheTree(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand)
	extras := map[string]string{
		"kit/example/shapes.cpp":  "void k() { __asm nop }\n",
		"tests/leaf/leaf.cpp":     "void t() { __asm nop }\n",
		"tools/helper.h":          "#define X __asm\n",
		"README.md":               "docs\n",
		"include/ww.h":            "#pragma once\n",
		".reddington/notes.txt":   "state\n",
		"node_modules/dep/dep.h":  "#pragma once\n",
		"src/ww_00401001.cpp":     "// 0x00401001 OPEN\n",
		"docs/guide.md":           "guide\n",
		"srcx/not-in-scope/z.cpp": "int z;\n",
	}
	for rel, text := range extras {
		p := filepath.Join(f.treeDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	opts := f.options("flags")
	inner, err := worker.NewFuncBytesScorer(f.decl.Config, opts, protocol.RunData{Functions: f.functionsSHA256})
	if err != nil {
		t.Fatal(err)
	}
	rec := &baseRecorder{inner: inner}
	opts.Scorer = rec
	res, err := worker.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	var got []string
	for rel := range rec.base {
		got = append(got, rel)
	}
	sort.Strings(got)
	want := "include/ww.h src/ww_00401000.cpp src/ww_00401001.cpp"
	if strings.Join(got, " ") != want {
		t.Fatalf("the scorer's base tree holds %v, want exactly %q", got, want)
	}
	for _, row := range res.Rows {
		if row.BuildError {
			t.Errorf("row %s is a build error: the kit's forbidden tokens must not reach the gate", row.Name)
		}
	}
}

// A func-bytes project has no tree-wide generator, so a run that names none works with the function-scoped default.
func TestAFuncBytesRunWithNoGeneratorNamedUsesFlags(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := newFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand)
	res, err := worker.Run(context.Background(), f.options(""))
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if res.Lease.Generator != "flags" || !res.Submitted {
		t.Fatalf("generator %q, submitted %v: want the flags default", res.Lease.Generator, res.Submitted)
	}
}

// TestNoLeaseIsClaimedForAFunctionWithNoSource: a worker that cannot build its generator (the function's source file is not in
// the checkout) must stop before it claims anything, or the function would stay claimed with nothing tried.
func TestNoLeaseIsClaimedForAFunctionWithNoSource(t *testing.T) {
	for _, generator := range []string{"flags", "author"} {
		t.Run(generator, func(t *testing.T) {
			h := newHarness(t)
			f := newFuncBytesFixture(t, h, []string{generator}, funcBytesVerifyCommand)
			if err := os.Remove(filepath.Join(f.treeDir, filepath.FromSlash(fbSource))); err != nil {
				t.Fatal(err)
			}
			before := len(h.srv.LedgerEvents(f.projectID))
			if _, err := worker.Run(context.Background(), f.options(generator)); err == nil {
				t.Fatal("worker.Run succeeded without the function's source")
			}
			for _, ev := range h.srv.LedgerEvents(f.projectID)[before:] {
				if ev.Kind == "lease" {
					t.Fatalf("a lease was claimed before the source was found: %+v", ev)
				}
			}
		})
	}
}
