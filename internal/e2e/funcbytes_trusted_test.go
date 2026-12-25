package e2e

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/prbot"
	"reddington/internal/trusted"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

// treeRecorder wraps the verifier's command runner and, while the scratch tree still exists, records the bytes of the
// function's source and whether a .reddington/flags file is there.
type treeRecorder struct {
	inner verify.Runner
	mu    sync.Mutex
	// source and hasFlagsFile describe the scratch tree of the last run; commands holds the expanded commands.
	source       []byte
	hasFlagsFile bool
	commands     []string
}

func (r *treeRecorder) Run(dir, command string, env []string) (string, string, error) {
	r.mu.Lock()
	r.source, _ = os.ReadFile(filepath.Join(dir, filepath.FromSlash(fbSource)))
	_, err := os.Stat(filepath.Join(dir, ".reddington", "flags"))
	r.hasFlagsFile = err == nil
	r.commands = append(r.commands, command)
	r.mu.Unlock()
	return r.inner.Run(dir, command, env)
}

// TestTrustedProcessorVerifiesAFlagsMatchWithTheRealGate runs the whole func-bytes path: the worker claims the sets that
// reproduce the function, and the trusted processor repeats the pinned gate command with the typed data and the pins.
func TestTrustedProcessorVerifiesAFlagsMatchWithTheRealGate(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := newFuncBytesFixtureSets(t, h, []string{"flags"}, funcBytesVerifyCommand, borlandFiveMoreSets)
	res, err := worker.Run(context.Background(), f.options("flags"))
	if err != nil || len(res.MatchKeys) != 2 {
		t.Fatalf("worker.Run: %v, match keys %v", err, res.MatchKeys)
	}
	key := res.MatchKeys[0]
	var row = res.Rows[0]
	for _, r := range res.Rows {
		if r.Key == key {
			row = r
		}
	}
	candidate := res.Candidates[key]

	rec := &treeRecorder{inner: verify.CommandRunner{}}
	processor := trusted.New(verify.New(rec, nil))
	sub := trusted.Submission{
		ProjectID: res.ProjectID, ConfigHash: res.ConfigHash, JobKey: res.Lease.JobKey, ContributorID: res.ContributorID,
		Row: row, Candidate: candidate,
		Identity: attribution.Identity{Name: "Ada Lovelace", Email: "ada@example.org", Login: "ada"},
		CreateOptions: prbot.CreateOptions{
			Repo: "example/repo", Base: "master", Head: "reddington/flags", Title: "Reddington: verified match",
		},
		FuncBytes: &trusted.FuncBytes{Function: fbFunction, Target: f.target, FunctionsFile: f.functions, RunData: res.RunData},
	}
	out, err := processor.Process(context.Background(), res.Config, f.treeDir, f.compilerDir, sub)
	if err != nil {
		t.Fatalf("trusted.Process: %v", err)
	}
	if !out.Verdict.Accepted || out.AcceptedRows != 1 {
		t.Fatalf("result = %+v", out)
	}

	// What the verifier checked is what the worker scored and what would be published, byte for byte: one source file,
	// no tree-wide flags file.
	if len(candidate.Files) != 1 || !bytes.Equal(rec.source, candidate.Files[fbSource]) || rec.hasFlagsFile {
		t.Fatalf("the verified tree differs from the candidate: source equal %v, flags file %v",
			bytes.Equal(rec.source, candidate.Files[fbSource]), rec.hasFlagsFile)
	}
	if len(rec.commands) == 0 {
		t.Fatal("the verifier ran no command")
	}
	// The digest the verifier passes is the one the coordinator served in the manifest the worker verified.
	if res.RunData.Functions != f.functionsSHA256 {
		t.Fatalf("the run carries the digest %q, the coordinator serves %q", res.RunData.Functions, f.functionsSHA256)
	}
	for _, want := range []string{"--functions " + filepath.ToSlash(f.functions), "--functions-sha256 " + f.functionsSHA256, "--runner native", "--strict-paths"} {
		if !strings.Contains(filepath.ToSlash(rec.commands[0]), want) {
			t.Errorf("the verified command lacks %q: %s", want, rec.commands[0])
		}
	}
}

// TestTrustedProcessorRefusesAHeaderThatSmugglesASwitch hands the processor a claimed match whose header asks for an
// include path: the pinned gate refuses it, so nothing is published.
func TestTrustedProcessorRefusesAHeaderThatSmugglesASwitch(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := newFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand)
	res, err := worker.Run(context.Background(), f.options("flags"))
	if err != nil || len(res.MatchKeys) == 0 {
		t.Fatalf("worker.Run: %v", err)
	}
	key := res.MatchKeys[0]
	candidate := res.Candidates[key]
	candidate.Files = map[string][]byte{fbSource: []byte("// 0x00401000 OPEN flags=-3 -O1 -Ievil\nvoid fn_00401000() {}\n")}
	var row = res.Rows[0]
	for _, r := range res.Rows {
		if r.Key == key {
			row = r
		}
	}
	processor := trusted.New(verify.New(verify.CommandRunner{}, nil))
	sub := trusted.Submission{
		ProjectID: res.ProjectID, ConfigHash: res.ConfigHash, JobKey: res.Lease.JobKey, Row: row, Candidate: candidate,
		Identity:      attribution.Identity{Name: "Ada Lovelace", Email: "ada@example.org", Login: "ada"},
		CreateOptions: prbot.CreateOptions{Repo: "example/repo", Base: "master", Head: "h", Title: "t"},
		FuncBytes:     &trusted.FuncBytes{Function: fbFunction, Target: f.target, FunctionsFile: f.functions, RunData: res.RunData},
	}
	out, err := processor.Process(context.Background(), res.Config, f.treeDir, f.compilerDir, sub)
	if !errors.Is(err, trusted.ErrNotVerified) || out.AcceptedRows != 0 || out.PR.URL != "" {
		t.Fatalf("err = %v, result = %+v: a smuggled switch must not verify", err, out)
	}
}
