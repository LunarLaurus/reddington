package mcp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/metrics"
	"reddington/internal/protocol"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func serveJSON(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, b Backend, name string, args map[string]any) (map[string]any, error) {
	t.Helper()
	return b.Call(name, args)
}

func TestHTTPBackendListsProjects(t *testing.T) {
	srv := serveJSON(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/projects" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`[{"project_id":"bh","config_hash":"abc","repo":"https://example.com/bh","base_commit":"def"}]`))
	})
	b := &HTTPBackend{Client: srv.Client(), ServerURL: srv.URL}
	got, err := call(t, b, "list_projects", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotJSON(t, got), "bh") {
		t.Fatalf("unexpected result: %s", gotJSON(t, got))
	}
}

func TestHTTPBackendVerifiesManifestBeforeReturningIt(t *testing.T) {
	pub, priv := testKey(t)
	m := protocol.Manifest{ProjectID: "bh", ConfigHash: "abc", ShardCount: 8}
	payload, err := protocol.CanonicalJSON(m)
	if err != nil {
		t.Fatal(err)
	}
	env, err := protocol.SignEnvelope(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	srv := serveJSON(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(env)
	})

	good := &HTTPBackend{Client: srv.Client(), ServerURL: srv.URL, ServerKey: pub}
	if _, err := call(t, good, "read_manifest", map[string]any{"project": "bh", "hash": "abc"}); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	otherPub, _ := testKey(t)
	wrong := &HTTPBackend{Client: srv.Client(), ServerURL: srv.URL, ServerKey: otherPub}
	if _, err := call(t, wrong, "read_manifest", map[string]any{"project": "bh", "hash": "abc"}); err == nil {
		t.Fatal("manifest accepted with wrong pinned key")
	}

	noKey := &HTTPBackend{Client: srv.Client(), ServerURL: srv.URL}
	if _, err := call(t, noKey, "read_manifest", map[string]any{"project": "bh", "hash": "abc"}); err == nil {
		t.Fatal("manifest accepted without a pinned key")
	}
}

func TestHTTPBackendGetMetricsVerifiesSignature(t *testing.T) {
	pub, priv := testKey(t)
	payload := []byte(`{"total_rows":7}`)
	env, err := protocol.SignEnvelope(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	srv := serveJSON(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(env)
	})
	b := &HTTPBackend{Client: srv.Client(), ServerURL: srv.URL, ServerKey: pub}
	got, err := call(t, b, "get_metrics", map[string]any{"project": "bh"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotJSON(t, got), "7") {
		t.Fatalf("metrics payload lost: %s", gotJSON(t, got))
	}
}

func TestHTTPBackendRecallPriorIsolation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "priors.jsonl")
	priors := []metrics.Prior{
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "i1", Lesson: "good"},
		{ProjectID: "other", ConfigHash: "h1", InputHash: "i2", Lesson: "leak"},
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "", Lesson: "stale"},
		{ProjectID: "bh", ConfigHash: "h2", InputHash: "i3", Lesson: "old-config"},
	}
	writeJSONL(t, path, priors)
	b := &HTTPBackend{PriorPath: path}
	got, err := call(t, b, "recall_prior", map[string]any{"project": "bh", "hash": "h1"})
	if err != nil {
		t.Fatal(err)
	}
	body := gotJSON(t, got)
	if strings.Contains(body, "leak") || strings.Contains(body, "stale") || strings.Contains(body, "old-config") {
		t.Fatalf("prior isolation failed: %s", body)
	}
	if !strings.Contains(body, "good") {
		t.Fatalf("valid prior missing: %s", body)
	}

	filtered, err := call(t, b, "recall_prior", map[string]any{"project": "bh", "hash": "h1", "input": "i9"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotJSON(t, filtered), "good") {
		t.Fatalf("input-hash filter failed: %s", gotJSON(t, filtered))
	}
}

func TestHTTPBackendRecallPriorWithoutStoreIsEmpty(t *testing.T) {
	b := &HTTPBackend{}
	got, err := call(t, b, "recall_prior", map[string]any{"project": "bh", "hash": "h1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotJSON(t, got), "[]") {
		t.Fatalf("expected empty priors: %s", gotJSON(t, got))
	}
}

func TestHTTPBackendClaimJobIsRateLimited(t *testing.T) {
	srv := serveJSON(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/lease" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"lease":{"id":"L1","job_key":"j1","project_id":"bh","config_hash":"h1","generator":"permute","shard_index":0,"shard_count":8,"expires_at_unix":1},"signature":"AAAA"}`))
	})
	b := &HTTPBackend{
		Client:    srv.Client(),
		ServerURL: srv.URL,
		Identity:  "ada@example.com",
		Limiter:   &RateLimiter{Max: 1, Window: 3600},
	}
	if _, err := call(t, b, "claim_job", map[string]any{"project": "bh", "hash": "h1", "generator": "permute"}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, b, "claim_job", map[string]any{"project": "bh", "hash": "h1", "generator": "permute"}); err == nil {
		t.Fatal("rate limit not enforced")
	}
}

func TestHTTPBackendSubmitCandidateWritesOutboxWithoutToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "outbox.jsonl")
	b := &HTTPBackend{Identity: "ada@example.com", OutboxPath: path}
	if _, err := call(t, b, "submit_candidate", map[string]any{
		"lease_id": "L1", "job_key": "j1", "project": "bh", "hash": "h1",
		"name": "cand.c", "key": "k1", "score": 42, "token": "ghp_secret",
	}); err == nil {
		t.Fatal("credential-shaped argument accepted")
	}
	got, err := call(t, b, "submit_candidate", map[string]any{
		"lease_id": "L1", "job_key": "j1", "project": "bh", "hash": "h1",
		"name": "cand.c", "key": "k1", "score": 42,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotJSON(t, got), "queued") {
		t.Fatalf("unexpected result: %s", gotJSON(t, got))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ghp_secret") {
		t.Fatalf("token leaked into outbox: %s", data)
	}
	if !strings.Contains(string(data), "ada@example.com") || !strings.Contains(string(data), "k1") {
		t.Fatalf("outbox missing provenance: %s", data)
	}
}

func TestHTTPBackendSubmitCandidateWithoutOutboxFailsClosed(t *testing.T) {
	b := &HTTPBackend{Identity: "ada@example.com"}
	if _, err := call(t, b, "submit_candidate", map[string]any{"key": "k1"}); err == nil {
		t.Fatal("candidate accepted with no outbox")
	}
}

func TestHTTPBackendCheckStatus(t *testing.T) {
	srv := serveJSON(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	b := &HTTPBackend{Client: srv.Client(), ServerURL: srv.URL}
	got, err := call(t, b, "check_status", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotJSON(t, got), "ok") {
		t.Fatalf("unexpected status: %s", gotJSON(t, got))
	}
}

func gotJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeJSONL(t *testing.T, path string, priors []metrics.Prior) {
	t.Helper()
	var buf strings.Builder
	for _, p := range priors {
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(buf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}
