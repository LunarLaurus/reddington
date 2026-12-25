package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"reddington/internal/engine"
	"reddington/internal/protocol"
)

// fakeServer answers the function-project endpoints and records what it was sent.
type fakeServer struct {
	mu       sync.Mutex
	srv      *httptest.Server
	projects string
	posts    map[string][]byte
	gets     []string
	status   map[string]int // path -> status override for POSTs
	// packetSource is the source path /packet answers with; empty means the honest "src/fn_a.cpp".
	packetSource string
	// key signs the manifest; manifest is what it serves (project ww, the hash of the lease).
	key      ed25519.PrivateKey
	manifest protocol.Manifest
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{
		projects: `[{"project_id":"ww","config_hash":"` + strings.Repeat("a", 64) + `","repo":"r","base_commit":"c"}]`,
		posts:    map[string][]byte{}, status: map[string]int{},
		key: key,
		manifest: protocol.Manifest{ProjectID: "ww", ConfigHash: strings.Repeat("a", 64), BaseCommit: strings.Repeat("c", 40),
			FunctionsSHA256: strings.Repeat("d", 64)},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodGet {
			f.gets = append(f.gets, r.URL.RequestURI())
		} else {
			body, _ := io.ReadAll(r.Body)
			f.posts[r.URL.Path] = body
			if code := f.status[r.URL.Path]; code != 0 {
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"error":"x"}`))
				return
			}
		}
		switch r.URL.Path {
		case "/projects":
			_, _ = w.Write([]byte(f.projects))
		case "/bands":
			_, _ = w.Write([]byte(`{"project":"ww","bands":[{"label":"1-16","min":1,"max":16,"total":2,"open":2}]}`))
		case "/packet":
			source := f.packetSource
			if source == "" {
				source = "src/fn_a.cpp"
			}
			enc, _ := json.Marshal(source)
			_, _ = w.Write([]byte(`{"project":"ww","function":"fn_a","source":` + string(enc) + `,"address":"0x00401000","size":6,"flags":"-3","gate":"g","rules":[],"untrusted_hints":[]}`))
		case "/lease":
			_, _ = w.Write([]byte(`{"lease":{"id":"L1","job_key":"j1","project_id":"ww","config_hash":"` + strings.Repeat("a", 64) +
				`","generator":"flags","function":"fn_a","shard_index":0,"shard_count":1,"expires_at_unix":4102444800},"signature":"c2lnbmVk"}`))
		case "/result":
			_, _ = w.Write([]byte(`{"accepted":1}`))
		case "/giveup":
			_, _ = w.Write([]byte(`{"recorded":true}`))
		case "/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/manifest":
			payload, _ := json.Marshal(f.manifest)
			env, _ := json.Marshal(protocol.SignedEnvelope{Payload: payload, Signature: ed25519.Sign(f.key, payload)})
			_, _ = w.Write(env)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

type fixedKey struct{ priv ed25519.PrivateKey }

func (f fixedKey) Load(string) (ed25519.PrivateKey, error) { return f.priv, nil }

func (f *fakeServer) backend(t *testing.T, keys KeySource) *HTTPBackend {
	t.Helper()
	return &HTTPBackend{Client: f.srv.Client(), ServerURL: f.srv.URL, Identity: "ada@example.com", Keys: keys,
		ServerKey: f.key.Public().(ed25519.PublicKey)}
}

func TestListBandsAndPacketPassTheServersViewThrough(t *testing.T) {
	f := newFakeServer(t)
	b := f.backend(t, nil)
	got, err := b.Call("list_bands", map[string]any{"project": "ww"})
	if err != nil || !strings.Contains(gotJSON(t, got), `"label":"1-16"`) {
		t.Fatalf("list_bands = %v, %v", got, err)
	}
	got, err = b.Call("packet", map[string]any{"project": "ww", "function": "fn_a"})
	if err != nil || !strings.Contains(gotJSON(t, got), `"address":"0x00401000"`) {
		t.Fatalf("packet = %v, %v", got, err)
	}
	if len(f.gets) != 2 || f.gets[0] != "/bands?project=ww" || f.gets[1] != "/packet?function=fn_a&project=ww" {
		t.Fatalf("requests = %v", f.gets)
	}
	if _, err := b.Call("list_bands", map[string]any{}); err == nil {
		t.Error("list_bands without a project")
	}
	for _, args := range []map[string]any{{"project": "ww"}, {"function": "fn_a"}, {"project": "ww", "function": "../x"}} {
		if _, err := b.Call("packet", args); err == nil {
			t.Errorf("packet %v accepted", args)
		}
	}
}

func TestClaimTakesAFunctionAndKeepsTheSignatureAwayFromTheAgent(t *testing.T) {
	f := newFakeServer(t)
	b := f.backend(t, nil)
	got, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"})
	if err != nil {
		t.Fatal(err)
	}
	out := gotJSON(t, got)
	if !strings.Contains(out, `"id":"L1"`) || !strings.Contains(out, `"function":"fn_a"`) || strings.Contains(out, "c2lnbmVk") || strings.Contains(out, "signature") {
		t.Fatalf("claim result = %s", out)
	}
	var sent struct {
		Project       string
		Hash          string
		Generator     string
		Function      string
		ContributorID string `json:"contributor_id"`
		ShardCount    int    `json:"shard_count"`
	}
	if err := json.Unmarshal(f.posts["/lease"], &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Project != "ww" || sent.Hash != strings.Repeat("a", 64) || sent.Function != "fn_a" || sent.Generator != "author" || sent.ShardCount != 1 || sent.ContributorID != "ada@example.com" {
		t.Fatalf("lease request = %+v", sent)
	}
	for name, args := range map[string]map[string]any{
		"no function": {"project": "ww"}, "no project": {"function": "fn_a"}, "bad function": {"project": "ww", "function": "a b"},
	} {
		if _, err := b.Call("claim", args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestClaimNeedsTheHashWhenTheProjectHasSeveralGenerations(t *testing.T) {
	f := newFakeServer(t)
	f.projects = `[{"project_id":"ww","config_hash":"` + strings.Repeat("a", 64) + `"},{"project_id":"ww","config_hash":"` + strings.Repeat("b", 64) + `"}]`
	b := f.backend(t, nil)
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("err = %v", err)
	}
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a", "hash": strings.Repeat("b", 64)}); err != nil {
		t.Fatalf("with a hash: %v", err)
	}
	if _, err := f.backend(t, nil).Call("claim", map[string]any{"project": "nobody", "function": "fn_a"}); err == nil {
		t.Error("an unknown project was claimed")
	}
}

// recordingScorer answers by the content of the candidate's source and records what it was asked to score.
type recordingScorer struct {
	outcome string
	err     error
	keys    []string
	files   []map[string][]byte
	base    map[string][]byte
	// baseSource is the declared source the bridge asked the checkout to be read for.
	baseSource string
	// run is the run data the bridge built the scorer with.
	run protocol.RunData
}

func (r *recordingScorer) Score(_ context.Context, key string, base map[string][]byte, c engine.Candidate) (engine.Outcome, error) {
	r.keys = append(r.keys, key)
	r.files = append(r.files, c.Files)
	r.base = base
	if r.err != nil {
		return engine.Outcome{}, r.err
	}
	out := engine.Outcome{Key: key, Name: c.Name, Outcome: r.outcome}
	if r.outcome == "scored" {
		out.Score = 1
	}
	if r.outcome == "build_error" {
		out.BuildError = true
	}
	return out, nil
}

// scoringBackend is a bridge with a key source, a checkout holding the agent's file at the packet's source path, and a scorer.
func scoringBackend(t *testing.T, f *fakeServer, scorer *recordingScorer, keys KeySource) (*HTTPBackend, string) {
	t.Helper()
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	const text = "// 0x00401000 OPEN flags=-3 size=6\nvoid fn_a() {}\n"
	if err := os.WriteFile(filepath.Join(tree, "src", "fn_a.cpp"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "README"), []byte("tree"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := f.backend(t, keys)
	b.Scoring = &Scoring{
		TreeDir: tree,
		Base: func(source string) (map[string][]byte, error) {
			scorer.baseSource = source
			return map[string][]byte{"src/fn_a.cpp": []byte("old"), "README": []byte("tree")}, nil
		},
		Scorer: func(project, function string, run protocol.RunData) (Scorer, error) {
			scorer.run = run
			return scorer, nil
		},
	}
	return b, text
}

func TestSubmitScoresTheAgentsFileAndSignsTheRowItGets(t *testing.T) {
	f := newFakeServer(t)
	pub, priv := testKey(t)
	scorer := &recordingScorer{outcome: "match"}
	b, text := scoringBackend(t, f, scorer, fixedKey{priv})
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a", "generator": "author"}); err != nil {
		t.Fatal(err)
	}
	got, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"})
	if err != nil || !strings.Contains(gotJSON(t, got), `"accepted":1`) || !strings.Contains(gotJSON(t, got), `"outcome":"match"`) {
		t.Fatalf("submit = %v, %v", got, err)
	}
	// The scorer saw the agent's file at the packet's source path, laid over the checkout.
	sum := sha256.Sum256([]byte(text))
	sha := hex.EncodeToString(sum[:])
	if scorer.baseSource != "src/fn_a.cpp" {
		t.Fatalf("the checkout was read for the source %q, want the packet's source path", scorer.baseSource)
	}
	if len(scorer.files) != 1 || string(scorer.files[0]["src/fn_a.cpp"]) != text || scorer.keys[0] != sha || scorer.base["README"] == nil {
		t.Fatalf("scorer saw keys %v files %v", scorer.keys, scorer.files)
	}
	// The scorer was built with the run data of the manifest the bridge fetched and verified for this submission.
	if scorer.run != f.manifest.RunData() {
		t.Fatalf("the scorer was built with %+v, want the manifest's %+v", scorer.run, f.manifest.RunData())
	}
	var req struct {
		Lease          protocol.Lease  `json:"lease"`
		LeaseSignature []byte          `json:"lease_signature"`
		Result         protocol.Result `json:"result"`
		Signature      []byte          `json:"signature"`
	}
	if err := json.Unmarshal(f.posts["/result"], &req); err != nil {
		t.Fatal(err)
	}
	if string(req.LeaseSignature) != "signed" || req.Lease.ID != "L1" || req.Result.Function != "fn_a" || req.Result.LeaseID != "L1" ||
		req.Result.JobKey != "j1" || req.Result.ContributorID != "ada@example.com" || len(req.Result.Rows) != 1 {
		t.Fatalf("result request = %+v", req)
	}
	row := req.Result.Rows[0]
	if row.Key != sha || row.Outcome != "match" || row.Name != "author:fn_a" {
		t.Fatalf("row = %+v", row)
	}
	payload, _ := protocol.CanonicalJSON(req.Result)
	if !ed25519.Verify(pub, payload, req.Signature) {
		t.Fatal("the result signature does not verify under the bridge's key")
	}
}

// The run data a submission is scored with comes only from a manifest signed with the bridge's pinned key: a manifest signed
// with another key stops the submission before anything is scored or sent.
func TestSubmitRefusesAManifestNotSignedWithThePinnedKey(t *testing.T) {
	f := newFakeServer(t)
	_, priv := testKey(t)
	scorer := &recordingScorer{outcome: "match"}
	b, _ := scoringBackend(t, f, scorer, fixedKey{priv})
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.key = other
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a", "generator": "author"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"}); err == nil ||
		!strings.Contains(err.Error(), "manifest") {
		t.Fatalf("a manifest signed with another key: %v", err)
	}
	if len(scorer.keys) != 0 || f.posts["/result"] != nil {
		t.Fatalf("scored %v, posted %q: nothing may be scored or sent", scorer.keys, f.posts["/result"])
	}
}

func TestTheOutcomeComesFromTheScorerNeverFromTheAgent(t *testing.T) {
	f := newFakeServer(t)
	_, priv := testKey(t)
	for _, outcome := range []string{"scored", "build_error"} {
		scorer := &recordingScorer{outcome: outcome}
		b, _ := scoringBackend(t, f, scorer, fixedKey{priv})
		if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
			t.Fatal(err)
		}
		// An agent that claims a match gets what the scorer says.
		if _, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1", "outcome": "match", "source_sha256": strings.Repeat("0", 64)}); err != nil {
			t.Fatalf("%s: %v", outcome, err)
		}
		var req struct {
			Result protocol.Result `json:"result"`
		}
		_ = json.Unmarshal(f.posts["/result"], &req)
		if row := req.Result.Rows[0]; row.Outcome != outcome || row.Key == strings.Repeat("0", 64) || row.BuildError != (outcome == "build_error") {
			t.Fatalf("%s: row = %+v", outcome, row)
		}
	}
}

func TestSubmitRefusesWhatItShouldNot(t *testing.T) {
	f := newFakeServer(t)
	_, priv := testKey(t)
	scorer := &recordingScorer{outcome: "match"}
	claimed, _ := scoringBackend(t, f, scorer, fixedKey{priv})
	if _, err := claimed.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
		t.Fatal(err)
	}
	good := map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for key, val := range good {
			m[key] = val
		}
		m[k] = v
		return m
	}
	for name, args := range map[string]map[string]any{
		"unknown lease":       with("lease_id", "L9"),
		"another function":    with("function", "fn_b"),
		"a path of its own":   with("source", "../../etc/passwd"),
		"another packet path": with("source", "src/other.cpp"),
		"a token as argument": with("token", "ghp_x"),
	} {
		if _, err := claimed.Call("submit", args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := f.posts["/result"]; ok || len(scorer.keys) != 0 {
		t.Fatal("a refused submit was scored or reached the server")
	}
	// The packet's own path may be named.
	if _, err := claimed.Call("submit", with("source", "src/fn_a.cpp")); err != nil {
		t.Fatalf("naming the packet's source path: %v", err)
	}
}

func TestSubmitNeedsAKeyAScorerAndAFileInTheTree(t *testing.T) {
	f := newFakeServer(t)
	_, priv := testKey(t)
	good := map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"}
	claim := func(b *HTTPBackend) {
		t.Helper()
		if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
			t.Fatal(err)
		}
	}
	// No key source: submission is off.
	off, _ := scoringBackend(t, f, &recordingScorer{outcome: "match"}, nil)
	claim(off)
	if _, err := off.Call("submit", good); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("no key source: %v", err)
	}
	// No scorer configured.
	noScorer := f.backend(t, fixedKey{priv})
	claim(noScorer)
	if _, err := noScorer.Call("submit", good); err == nil || !strings.Contains(err.Error(), "scor") {
		t.Fatalf("no scorer: %v", err)
	}
	// A lease claimed in another process is unknown here.
	other, _ := scoringBackend(t, f, &recordingScorer{outcome: "match"}, fixedKey{priv})
	if _, err := other.Call("submit", good); err == nil || !strings.Contains(err.Error(), "claim") {
		t.Fatalf("no claim in this process: %v", err)
	}
	// The agent has not written its file.
	empty, _ := scoringBackend(t, f, &recordingScorer{outcome: "match"}, fixedKey{priv})
	claim(empty)
	if err := os.Remove(filepath.Join(empty.Scoring.TreeDir, "src", "fn_a.cpp")); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.Call("submit", good); err == nil || !strings.Contains(err.Error(), "src/fn_a.cpp") {
		t.Fatalf("no file: %v", err)
	}
	// A scorer failure is an error, not a row.
	broken, _ := scoringBackend(t, f, &recordingScorer{err: errors.New("gate setup is broken")}, fixedKey{priv})
	claim(broken)
	if _, err := broken.Call("submit", good); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("scorer failure: %v", err)
	}
	// The server saying duplicate is an error the agent can read.
	f.status["/result"] = http.StatusConflict
	dup, _ := scoringBackend(t, f, &recordingScorer{outcome: "match"}, fixedKey{priv})
	claim(dup)
	if _, err := dup.Call("submit", good); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("a conflict: %v", err)
	}
}

func TestGiveupSendsTheReasonAndTheHeldLease(t *testing.T) {
	f := newFakeServer(t)
	b := f.backend(t, nil)
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
		t.Fatal(err)
	}
	got, err := b.Call("giveup", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1", "reason": "one slot short", "closest_source_sha256": strings.Repeat("ab", 32)})
	if err != nil || !strings.Contains(gotJSON(t, got), `"recorded":true`) {
		t.Fatalf("giveup = %v, %v", got, err)
	}
	var sent map[string]string
	if err := json.Unmarshal(f.posts["/giveup"], &sent); err != nil {
		t.Fatal(err)
	}
	if sent["lease_id"] != "L1" || sent["reason"] != "one slot short" || sent["hash"] != strings.Repeat("a", 64) || sent["function"] != "fn_a" ||
		sent["contributor_id"] != "ada@example.com" || sent["closest_source_sha256"] != strings.Repeat("ab", 32) {
		t.Fatalf("giveup request = %v", sent)
	}
	for name, args := range map[string]map[string]any{
		"no reason":     {"project": "ww", "function": "fn_a", "lease_id": "L1"},
		"long reason":   {"project": "ww", "function": "fn_a", "lease_id": "L1", "reason": strings.Repeat("x", 201)},
		"unknown lease": {"project": "ww", "function": "fn_a", "lease_id": "L9", "reason": "r"},
		"bad hash":      {"project": "ww", "function": "fn_a", "lease_id": "L1", "reason": "r", "closest_source_sha256": "zz"},
	} {
		if _, err := b.Call("giveup", args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStatusReportsTheServerTheQueueAndTheLeasesThisBridgeHolds(t *testing.T) {
	f := newFakeServer(t)
	b := f.backend(t, nil)
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
		t.Fatal(err)
	}
	got, err := b.Call("status", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	out := gotJSON(t, got)
	for _, want := range []string{`"server":"ok"`, `"lease_id":"L1"`, `"function":"fn_a"`, `"project":"ww"`} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %s: %s", want, out)
		}
	}
	if strings.Contains(out, "signed") || strings.Contains(out, "c2lnbmVk") {
		t.Fatalf("status leaks a signature: %s", out)
	}
}

func TestClaimNeverSplitsAFunctionWhateverTheGenerator(t *testing.T) {
	for _, generator := range []string{"author", "flags", ""} {
		f := newFakeServer(t)
		args := map[string]any{"project": "ww", "function": "fn_a"}
		if generator != "" {
			args["generator"] = generator
		}
		if _, err := f.backend(t, nil).Call("claim", args); err != nil {
			t.Fatal(err)
		}
		var sent struct {
			ShardCount int `json:"shard_count"`
		}
		if err := json.Unmarshal(f.posts["/lease"], &sent); err != nil || sent.ShardCount != 1 {
			t.Errorf("generator %q: shard_count %d (%v), want 1", generator, sent.ShardCount, err)
		}
	}
}
