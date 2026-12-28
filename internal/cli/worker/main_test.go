package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/onboarding"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/server"
	"reddington/internal/trusted"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

type okRunner struct{}

func (okRunner) Run(dir, command string, env []string) (string, string, error) {
	return "ok", "", nil
}

func newCLIFixture(t *testing.T) (configPath, treeDir, toolchainDir, projectID, seed, serverURL string, client *http.Client) {
	t.Helper()
	dir := t.TempDir()

	toolchainDir = filepath.Join(dir, "toolchain")
	if err := os.MkdirAll(toolchainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolchainDir, "cc"), []byte("test compiler\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	toolchainHash := verify.HashDir(toolchainDir)

	treeDir = filepath.Join(dir, "tree")
	if err := os.MkdirAll(treeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	source := "int a = 1;\nint b = 2;\nint x = a + b;\nint y = a * b;\nint z = x;\nz = z + y;\n"
	if err := os.WriteFile(filepath.Join(treeDir, "main.c"), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}

	configPath = filepath.Join(dir, "config.toml")
	document := fmt.Sprintf(`[project]
id = "loop-project"
repo = "https://github.com/example/loop-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"
[rom]
name = "loop.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
[server]
url = "https://coordinator.example.org"
[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = %q
[assets]
manifest = "assets.json"
[build]
command = "make"
verify_command = "make verify"
match_gate = "rom-sha1"
[work]
generators = ["permute"]
shard_count = 4
salt = "0123456789abcdef"
`, toolchainHash)
	if err := os.WriteFile(configPath, []byte(document), 0o644); err != nil {
		t.Fatal(err)
	}
	decl, err := onboarding.LoadProject(configPath)
	if err != nil {
		t.Fatal(err)
	}
	projectID = decl.Config.Project.ID

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 300,
	}, server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Register(projectID, decl.ConfigHash, decl.Config.Project.Repo,
		decl.Config.Project.BaseCommit, pub); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return configPath, treeDir, toolchainDir, projectID,
		base64.StdEncoding.EncodeToString(priv.Seed()), ts.URL, ts.Client()
}

func TestWorkerCommandWiresFullLoopThroughKeyring(t *testing.T) {
	configPath, treeDir, toolchainDir, projectID, seed, serverURL, httpClient := newCLIFixture(t)
	ring := platform.NewFakeKeyring()
	if err := ring.Set(worker.KeyringService, worker.KeyringUser(projectID), seed); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	a := &app{
		Env:     func(string) string { return "" },
		Keyring: ring,
		Client:  httpClient,
		Runner:  okRunner{},
	}
	args := []string{
		"--config", configPath, "--tree", treeDir, "--server", serverURL,
		"--contributor", "ada", "--process",
		"--contributor-name", "Ada Lovelace", "--contributor-email", "ada@example.org",
		"--repo", "example/repo", "--base", "master", "--head", "reddington/loop",
		"--toolchain-dir", toolchainDir,
	}
	if err := a.Run(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatalf("worker command: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"accepted", prbot.DryRunBaseURL, "Co-authored-by: Ada Lovelace <ada@example.org>"} {
		if !strings.Contains(out, want) {
			t.Fatalf("command output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, seed) || strings.Contains(stderr.String(), seed) {
		t.Fatal("submission key appeared in command output")
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("worker command changed the project config")
	}
}

func TestWorkerCommandAcceptsExplicitKeyAndRejectsLeaks(t *testing.T) {
	configPath, treeDir, _, _, seed, serverURL, httpClient := newCLIFixture(t)
	args := []string{
		"--config", configPath, "--tree", treeDir, "--server", serverURL,
		"--contributor", "ada", "--submission-key", seed,
	}
	var stdout, stderr bytes.Buffer
	a := &app{Env: func(string) string { return "" }, Keyring: platform.NewFakeKeyring(), Client: httpClient}
	if err := a.Run(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatalf("explicit key run: %v", err)
	}
	if strings.Contains(stdout.String(), seed) || strings.Contains(stderr.String(), seed) {
		t.Fatal("explicit key appeared in output")
	}

	badKey := "definitely-not-a-base64-key"
	args[len(args)-1] = badKey
	var badOut, badErr bytes.Buffer
	err := a.Run(context.Background(), args, &badOut, &badErr)
	if err == nil {
		t.Fatal("malformed submission key was accepted")
	}
	if strings.Contains(err.Error(), badKey) || strings.Contains(badErr.String(), badKey) {
		t.Fatalf("malformed key was echoed: %v", err)
	}
}

func TestRealPRIsExplicitOptIn(t *testing.T) {
	a := &app{Keyring: platform.NewFakeKeyring()}
	creator, err := a.prCreator(options{}, "loop-project")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := creator.(prbot.DryRunCreator); !ok {
		t.Fatalf("default creator = %T, want dry run", creator)
	}
	if _, err := a.prCreator(options{RealPR: true, PRAPIURL: "https://api.example.org"}, "loop-project"); err == nil {
		t.Fatal("real PR creator built without a keyring token")
	}
}

func TestParseOptionsAcceptsTheFuncBytesFlags(t *testing.T) {
	opts, err := parseOptions([]string{"--function", "ww_0044081d", "--target", "/t/WIDGET.EXE",
		"--toolchain-dir", "/c/BC45"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Function != "ww_0044081d" || opts.Target != "/t/WIDGET.EXE" || opts.ToolchainDir != "/c/BC45" {
		t.Fatalf("options = %+v", opts)
	}
}

func TestParseOptionsAcceptsTheFunctionListFlag(t *testing.T) {
	opts, err := parseOptions([]string{"--functions", "/lists/functions.toml"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.FunctionsFile != "/lists/functions.toml" {
		t.Fatalf("options = %+v", opts)
	}
}

func TestBuildSubmissionCarriesTheFuncBytesData(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.MatchGate = "func-bytes"
	runData := protocol.RunData{BaseCommit: strings.Repeat("c", 40), Functions: strings.Repeat("d", 64)}
	res := worker.Result{ProjectID: "p", ConfigHash: "h", ContributorID: "ada", Config: cfg, Lease: protocol.Lease{JobKey: "job"},
		RunData: runData}
	opts := options{Function: "ww_1", Target: "/t/WIDGET.EXE", FunctionsFile: "/l/functions.toml", ContributorName: "Ada", ContributorEmail: "ada@example.org"}
	sub, err := buildSubmission(res, opts, protocol.ResultRow{Key: "k"}, engine.Candidate{Name: "c"})
	if err != nil {
		t.Fatal(err)
	}
	// The verification checks the lists against the manifest the run verified, never against a fresh one.
	if sub.FuncBytes == nil || sub.FuncBytes.Function != "ww_1" || sub.FuncBytes.Target != "/t/WIDGET.EXE" ||
		sub.FuncBytes.FunctionsFile != "/l/functions.toml" || sub.FuncBytes.RunData != runData {
		t.Fatalf("typed data = %+v", sub.FuncBytes)
	}
	if sub.ProjectID != "p" || sub.JobKey != "job" || sub.Identity.Name != "Ada" || sub.Row.Key != "k" {
		t.Fatalf("submission = %+v", sub)
	}
	opts.FunctionsFile = ""
	if _, err := buildSubmission(res, opts, protocol.ResultRow{}, engine.Candidate{}); err == nil || !strings.Contains(err.Error(), "--functions") {
		t.Fatalf("a func-bytes --process without the function list: %v", err)
	}
	cfg.Build.MatchGate = "rom-sha1"
	sub, err = buildSubmission(res, opts, protocol.ResultRow{}, engine.Candidate{})
	if err != nil || sub.FuncBytes != nil {
		t.Fatalf("a ROM project got typed data: %+v, %v", sub.FuncBytes, err)
	}
}

func TestTheVerifierSinkIsOnlyBuiltWhenTheVerifierSeedIsSet(t *testing.T) {
	seed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	lookup := func(key string) string {
		if key == "REDDINGTON_VERIFIER_SEED" {
			return seed
		}
		return ""
	}
	sink, err := verifierSink("https://coordinator.example", func(string) string { return "" }, nil)
	if err != nil || sink != nil {
		t.Fatalf("no seed: sink %v, err %v", sink, err)
	}
	sink, err = verifierSink("https://coordinator.example", lookup, nil)
	if err != nil || sink == nil {
		t.Fatalf("seed set: sink %v, err %v", sink, err)
	}
	if s, ok := sink.(*trusted.ServerVerifiedSink); !ok || s.ServerURL != "https://coordinator.example" || len(s.Key) != 64 {
		t.Fatalf("sink = %#v", sink)
	}
	bad := func(string) string { return "not-a-seed-secret-value" }
	if _, err := verifierSink("https://coordinator.example", bad, nil); err == nil || strings.Contains(err.Error(), "not-a-seed-secret-value") {
		t.Fatalf("a malformed seed: err %v (the seed must never appear in an error)", err)
	}
}

// The verifier's seed can also be a file, such as one keygen wrote: a host keeps it in a mode 600 file rather than in a
// variable. A file that is named but missing is an error, and so is a seed given both ways.
func TestTheVerifierSeedCanBeAFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "verifier.seed")
	seed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := platform.WriteFileAtomicOwnerOnly(path, []byte(seed+"\n")); err != nil {
		t.Fatal(err)
	}
	env := func(vars map[string]string) func(string) string { return func(k string) string { return vars[k] } }
	sink, err := verifierSink("https://coordinator.example", env(map[string]string{"REDDINGTON_VERIFIER_SEED_FILE": path}), nil)
	if err != nil {
		t.Fatalf("seed file: %v", err)
	}
	if s, ok := sink.(*trusted.ServerVerifiedSink); !ok || len(s.Key) != 64 {
		t.Fatalf("seed file: sink = %#v", sink)
	}
	missing := filepath.Join(dir, "absent.seed")
	if _, err := verifierSink("https://coordinator.example",
		env(map[string]string{"REDDINGTON_VERIFIER_SEED_FILE": missing}), nil); err == nil {
		t.Fatal("a missing seed file was accepted")
	}
	both := env(map[string]string{"REDDINGTON_VERIFIER_SEED": seed, "REDDINGTON_VERIFIER_SEED_FILE": path})
	if _, err := verifierSink("https://coordinator.example", both, nil); err == nil {
		t.Fatal("a seed given both as a variable and as a file was accepted")
	}
}

func TestOneFunctionIsVerifiedOnceWhateverNumberOfSetsMatch(t *testing.T) {
	funcBytes := worker.Result{Config: &config.Config{}, MatchKeys: []string{"c3", "a1", "b2"}}
	funcBytes.Config.Build.MatchGate = "func-bytes"
	if got := keysToProcess(funcBytes); len(got) != 1 {
		t.Fatalf("func-bytes keys = %v: want one key only", got)
	}
	rom := worker.Result{Config: &config.Config{}, MatchKeys: []string{"c3", "a1", "b2"}}
	rom.Config.Build.MatchGate = "rom-sha1"
	if got := keysToProcess(rom); strings.Join(got, ",") != "c3,a1,b2" {
		t.Fatalf("ROM keys = %v: a ROM project keeps every claimed key", got)
	}
	if got := keysToProcess(worker.Result{Config: funcBytes.Config}); len(got) != 0 {
		t.Fatalf("no keys = %v", got)
	}
}

func TestTheShortestMatchingSetIsTheOneVerified(t *testing.T) {
	cand := func(name string) engine.Candidate { return engine.Candidate{Name: name, Kind: "flags"} }
	res := worker.Result{
		Config: &config.Config{},
		// The row hashes sort in the opposite order to the sets, so a pick by hash would choose the longest.
		MatchKeys: []string{"a1", "b2", "c3", "d4", "e5"},
		Candidates: map[string]engine.Candidate{
			"a1": cand("flags:-3 -O2 -r-"), "b2": cand("flags:-3 -O1 -r-"), "c3": cand("flags:-3 -O2"),
			"d4": cand("flags:-3 -O1"), "e5": cand("flags:-3 -O1 -r-"),
		},
	}
	res.Config.Build.MatchGate = "func-bytes"
	if got := keysToProcess(res); len(got) != 1 || got[0] != "d4" {
		t.Fatalf("keys = %v: want d4, the set with the fewest switches, then the first by text (flags:-3 -O1)", got)
	}
	// Equal switch counts: the text order decides, and the same set always gives the same key.
	delete(res.Candidates, "d4")
	res.MatchKeys = []string{"a1", "b2", "c3", "e5"}
	for i := 0; i < 5; i++ {
		res.MatchKeys[0], res.MatchKeys[3] = res.MatchKeys[3], res.MatchKeys[0]
		if got := keysToProcess(res); len(got) != 1 || res.Candidates[got[0]].Name != "flags:-3 -O2" {
			t.Fatalf("keys = %v: want the set flags:-3 -O2", got)
		}
	}
	// A key with no candidate sorts last and never wins over a named set.
	res.MatchKeys = []string{"zz", "c3"}
	if got := keysToProcess(res); len(got) != 1 || got[0] != "c3" {
		t.Fatalf("keys = %v", got)
	}
}

func TestTheOpenFlagMarksTheFunctionListAsTheOpenList(t *testing.T) {
	opts, err := parseOptions([]string{"--functions", "/lists/open.toml", "--open"}, io.Discard)
	if err != nil || !opts.OpenList {
		t.Fatalf("options = %+v, err %v", opts, err)
	}
	cfg := &config.Config{}
	cfg.Build.MatchGate = "func-bytes"
	res := worker.Result{Config: cfg}
	opts.Function, opts.Target = "ww_1", "/t/W.EXE"
	sub, err := buildSubmission(res, opts, protocol.ResultRow{}, engine.Candidate{})
	if err != nil || sub.FuncBytes == nil || !sub.FuncBytes.OpenList {
		t.Fatalf("submission = %+v, err %v", sub.FuncBytes, err)
	}
}

func TestARunWithNoCandidatesSaysSoInsteadOfAcceptedZeroRows(t *testing.T) {
	res := worker.Result{ProjectID: "p", ConfigHash: "h", Lease: protocol.Lease{ID: "L1", JobKey: "J1"}}
	got := describeRun(res, "ww_0044081d")
	if !strings.Contains(got, "no candidates for this function") || strings.Contains(got, "accepted") {
		t.Fatalf("describeRun = %q", got)
	}
	if got := describeRun(res, ""); !strings.Contains(got, "no candidates in this shard") {
		t.Fatalf("a run with no function named: %q", got)
	}
	res.Accepted = 16
	res.Submitted = true
	res.Candidates = map[string]engine.Candidate{"k": {}}
	if got := describeRun(res, "ww_0044081d"); !strings.Contains(got, "accepted 16 row(s)") || strings.Contains(got, "no candidates") {
		t.Fatalf("describeRun = %q", got)
	}
}

// A container log must show what won, not just how many rows were accepted.
func TestAFuncBytesRunPrintsOneLinePerClaimedMatch(t *testing.T) {
	res := worker.Result{
		Accepted: 3, Submitted: true, MatchKeys: []string{"k2", "k1"},
		Candidates: map[string]engine.Candidate{
			"k1": {Name: "flags:-3 -O1"}, "k2": {Name: "flags:-3 -r-"}, "k3": {Name: "flags:-3"},
		},
	}
	got := matchLines(res, "ww_0044081d")
	want := []string{"match: ww_0044081d flags:-3 -O1", "match: ww_0044081d flags:-3 -r-"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("matchLines = %q, want %q (sorted by name; the unclaimed k3 is not listed)", got, want)
	}
	if lines := matchLines(res, ""); len(lines) != 0 {
		t.Fatalf("a run without a function printed %q", lines)
	}
	res.MatchKeys = nil
	if lines := matchLines(res, "ww_0044081d"); len(lines) != 0 {
		t.Fatalf("a run with no claimed match printed %q", lines)
	}
}

func TestParseOptionsAcceptsTheSymbolsFlagAndItReachesTheVerifier(t *testing.T) {
	opts, err := parseOptions([]string{"--symbols", "/lists/symbols.toml"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.SymbolsFile != "/lists/symbols.toml" {
		t.Fatalf("options = %+v", opts)
	}
	cfg := &config.Config{}
	cfg.Build.MatchGate = "func-bytes"
	res := worker.Result{ProjectID: "p", ConfigHash: "h", ContributorID: "ada", Config: cfg, Lease: protocol.Lease{JobKey: "job"}}
	opts.Function, opts.Target, opts.FunctionsFile = "ww_1", "/t/WIDGET.EXE", "/l/functions.toml"
	sub, err := buildSubmission(res, opts, protocol.ResultRow{Key: "k"}, engine.Candidate{Name: "c"})
	if err != nil || sub.FuncBytes == nil || sub.FuncBytes.Symbols != "/lists/symbols.toml" {
		t.Fatalf("typed data = %+v, err %v", sub.FuncBytes, err)
	}
}

// A run that generated nothing claimed no lease: its line says so and gives the generator's reason, with no lease or job.
func TestARunThatClaimedNoLeaseSaysWhy(t *testing.T) {
	res := worker.Result{ProjectID: "p", ConfigHash: "h", Why: "a second call"}
	got := describeRun(res, "ww_0044081d")
	for _, want := range []string{"no candidates for this function", "no lease claimed", "a second call"} {
		if !strings.Contains(got, want) {
			t.Errorf("describeRun = %q, want %q in it", got, want)
		}
	}
	if strings.Contains(got, "lease  ") || strings.Contains(got, "job") {
		t.Errorf("a run with no lease names one: %q", got)
	}
}
