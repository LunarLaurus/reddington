package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"reddington/internal/onboarding"
	"reddington/internal/protocol"
	"reddington/internal/server"
	"reddington/internal/shard"
	"reddington/internal/verify"
)

// repoRoot is relative to this package's directory (internal/e2e).
func repoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Clean(filepath.Join("..", ".."))
}

func mustLoadProject(t *testing.T, path string) *onboarding.Project {
	t.Helper()
	p, err := onboarding.LoadProject(path)
	if err != nil {
		t.Fatalf("LoadProject(%s): %v", path, err)
	}
	return p
}

func base64PublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// project is one registered generation. The server-facing id is the config's
// declared [project].id: onboarding's derived id is repo-slug:hash-prefix, and
// the server registry's id grammar is deliberately restricted to [A-Za-z0-9._-].
// Both identities come from the config file; no project code is involved.
type project struct {
	id   string
	hash string
	decl *onboarding.Project
	priv ed25519.PrivateKey
}

type harness struct {
	t          *testing.T
	srv        *server.Server
	httpServer *httptest.Server
	signer     server.Signer
	byDecl     map[*onboarding.Project]*project
}

func newHarness(t *testing.T, extra ...server.Option) *harness {
	t.Helper()
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	cfg := server.Config{
		ListenAddress:   server.DefaultListenAddr,
		StateDir:        t.TempDir(),
		LeaseTTLSeconds: 300,
	}
	srv, err := server.New(cfg, append([]server.Option{server.WithSigner(signer)}, extra...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &harness{
		t:          t,
		srv:        srv,
		httpServer: ts,
		signer:     signer,
		byDecl:     make(map[*onboarding.Project]*project),
	}
}

func (h *harness) register(t *testing.T, decl *onboarding.Project) *project {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	id := decl.Config.Project.ID
	if err := h.srv.Register(id, decl.ConfigHash, decl.Config.Project.Repo,
		decl.Config.Project.BaseCommit, priv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("Register(%s): %v", id, err)
	}
	p := &project{id: id, hash: decl.ConfigHash, decl: decl, priv: priv}
	h.byDecl[decl] = p
	return p
}

func (h *harness) projectOf(t *testing.T, decl *onboarding.Project) *project {
	t.Helper()
	p, ok := h.byDecl[decl]
	if !ok {
		t.Fatalf("project %s was not registered", decl.Config.Project.ID)
	}
	return p
}

// testResponse carries the status and body of a real loopback HTTP exchange.
type testResponse struct {
	Code int
	Body bytes.Buffer
}

func (h *harness) do(t *testing.T, req *http.Request) *testResponse {
	t.Helper()
	resp, err := h.httpServer.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", req.Method, req.URL, err)
	}
	return &testResponse{Code: resp.StatusCode, Body: *bytes.NewBuffer(body)}
}

func (h *harness) get(t *testing.T, path string) *testResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.httpServer.URL+path, nil)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return h.do(t, req)
}

func (h *harness) post(t *testing.T, path string, v any) *testResponse {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s request: %v", path, err)
	}
	req, err := http.NewRequest(http.MethodPost, h.httpServer.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	return h.do(t, req)
}

func verifySignedPayload(h *harness, v any, signature []byte) error {
	payload, err := protocol.CanonicalJSON(v)
	if err != nil {
		return err
	}
	if !h.signer.Verify(payload, signature) {
		return errors.New("signature did not verify with server public key")
	}
	return nil
}

func manifestQuery(p *project) string {
	return "project=" + url.QueryEscape(p.id) + "&hash=" + url.QueryEscape(p.hash)
}

func (h *harness) manifestEnvelope(t *testing.T, p *project) protocol.SignedEnvelope {
	t.Helper()
	rec := h.get(t, "/manifest?"+manifestQuery(p))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /manifest = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode manifest envelope: %v; body %s", err, rec.Body.String())
	}
	if _, err := protocol.VerifyEnvelope(h.signer.PublicKey(), env); err != nil {
		t.Fatalf("VerifyEnvelope(manifest): %v", err)
	}
	return env
}

func (h *harness) manifest(t *testing.T, p *project) protocol.Manifest {
	t.Helper()
	env := h.manifestEnvelope(t, p)
	var m protocol.Manifest
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatalf("decode manifest payload: %v", err)
	}
	return m
}

func (h *harness) claim(t *testing.T, p *project, generator string) server.SignedLease {
	t.Helper()
	rec := h.post(t, "/lease", server.LeaseRequest{
		Project:       p.id,
		Hash:          p.hash,
		Generator:     generator,
		ContributorID: "ada",
		ShardCount:    p.decl.Config.Work.ShardCount,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /lease = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var sl server.SignedLease
	if err := json.Unmarshal(rec.Body.Bytes(), &sl); err != nil {
		t.Fatalf("decode lease: %v; body %s", err, rec.Body.String())
	}
	if err := verifySignedPayload(h, sl.Lease, sl.Signature); err != nil {
		t.Fatalf("verify lease: %v", err)
	}
	return sl
}

// rowsForShard turns the claimed shard's deterministic positions into compact
// outcome rows. Keys are content hashes, so no candidate body travels.
func (h *harness) rowsForShard(t *testing.T, p *project, sl server.SignedLease) []protocol.ResultRow {
	t.Helper()
	positions, err := shard.ShardIndexes(16, sl.Lease.ShardIndex, sl.Lease.ShardCount)
	if err != nil {
		t.Fatalf("ShardIndexes(16, %d, %d): %v", sl.Lease.ShardIndex, sl.Lease.ShardCount, err)
	}
	rows := make([]protocol.ResultRow, 0, len(positions))
	base := map[string][]byte{"base.c": []byte("base body\n")}
	for i, pos := range positions {
		candidate := map[string][]byte{"candidate.c": []byte(fmt.Sprintf("candidate body %d\n", pos))}
		key := shard.CandidateKey(p.decl.Config.Work.Salt, fmt.Sprintf("func_%d", pos), base, candidate)
		outcome := "improved"
		if i == 0 {
			outcome = "match"
		}
		rows = append(rows, protocol.ResultRow{
			Name:          fmt.Sprintf("candidate-%d", pos),
			Key:           key,
			Outcome:       outcome,
			Score:         pos + 1,
			Shape:         "ok",
			ToolchainHash: p.decl.Config.Toolchain.CompilerDirSHA256,
		})
	}

	var buf bytes.Buffer
	if err := shard.WriteRows(&buf, rows); err != nil {
		t.Fatalf("WriteRows: %v", err)
	}
	readBack, err := shard.ReadRows(&buf)
	if err != nil {
		t.Fatalf("ReadRows: %v", err)
	}
	if !reflect.DeepEqual(readBack, rows) {
		t.Fatalf("row round trip changed rows: got %+v, want %+v", readBack, rows)
	}
	return readBack
}

func (h *harness) resultRequest(t *testing.T, p *project, sl server.SignedLease, rows []protocol.ResultRow) server.ResultRequest {
	t.Helper()
	res := protocol.Result{
		LeaseID:       sl.Lease.ID,
		ProjectID:     p.id,
		ConfigHash:    p.hash,
		JobKey:        sl.Lease.JobKey,
		ContributorID: "ada",
		Rows:          rows,
	}
	payload, err := protocol.CanonicalJSON(res)
	if err != nil {
		t.Fatalf("CanonicalJSON(result): %v", err)
	}
	return server.ResultRequest{
		Lease:          sl.Lease,
		LeaseSignature: sl.Signature,
		Result:         res,
		Signature:      ed25519.Sign(p.priv, payload),
	}
}

func (h *harness) submit(t *testing.T, p *project, sl server.SignedLease, rows []protocol.ResultRow) server.ResultResponse {
	t.Helper()
	rec := h.post(t, "/result", h.resultRequest(t, p, sl, rows))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var body server.ResultResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode result response: %v; body %s", err, rec.Body.String())
	}
	return body
}

type resubmission struct {
	Code int
	Body server.ResultResponse
}

func (h *harness) resubmit(t *testing.T, p *project, sl server.SignedLease, rows []protocol.ResultRow) resubmission {
	t.Helper()
	rec := h.post(t, "/result", h.resultRequest(t, p, sl, rows))
	var body server.ResultResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode resubmit response: %v; body %s", err, rec.Body.String())
	}
	return resubmission{Code: rec.Code, Body: body}
}

func (h *harness) ledger(t *testing.T, p *project) []protocol.LedgerEvent {
	t.Helper()
	rec := h.get(t, "/ledger?project="+url.QueryEscape(p.id))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ledger = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var events []protocol.LedgerEvent
	for i, line := range strings.Split(strings.TrimSpace(rec.Body.String()), "\n") {
		if line == "" {
			continue
		}
		var ev protocol.LedgerEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("ledger line %d: %v: %s", i, err, line)
		}
		events = append(events, ev)
	}
	return events
}

func (h *harness) metrics(t *testing.T, p *project) server.Metrics {
	t.Helper()
	rec := h.get(t, "/metrics?project="+url.QueryEscape(p.id))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode metrics envelope: %v; body %s", err, rec.Body.String())
	}
	if _, err := protocol.VerifyEnvelope(h.signer.PublicKey(), env); err != nil {
		t.Fatalf("VerifyEnvelope(metrics): %v", err)
	}
	var m server.Metrics
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatalf("decode metrics payload: %v", err)
	}
	return m
}

// verificationTree builds the smallest real directories the gate requires.
// The config hashes are documented placeholders, so the fake toolchain's
// actual hash is used rather than pretending the placeholder is authentic.
func verificationTree(t *testing.T) (baseDir, toolchainDir string) {
	t.Helper()
	baseDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "src.c"), []byte("int main(void){return 0;}\n"), 0o644); err != nil {
		t.Fatalf("write base source: %v", err)
	}
	toolchainDir = filepath.Join(t.TempDir(), "toolchain")
	if err := os.MkdirAll(toolchainDir, 0o755); err != nil {
		t.Fatalf("mkdir toolchain: %v", err)
	}
	if err := os.WriteFile(filepath.Join(toolchainDir, "cc"), []byte("fake compiler\n"), 0o755); err != nil {
		t.Fatalf("write toolchain: %v", err)
	}
	return baseDir, toolchainDir
}

func verificationInput(t *testing.T, p *project, sl server.SignedLease, row protocol.ResultRow,
	baseDir, toolchainDir string) verify.Input {
	t.Helper()
	return verify.Input{
		ProjectID:        p.id,
		ConfigHash:       p.hash,
		JobKey:           sl.Lease.JobKey,
		RowKey:           row.Key,
		BaseDir:          baseDir,
		Patch:            map[string][]byte{"src.c": []byte("int main(void){return 1;}\n")},
		VerifyCommand:    p.decl.Config.Build.VerifyCommand,
		ToolchainDir:     toolchainDir,
		ToolchainSHA256:  verify.HashDir(toolchainDir),
		ContributorMatch: true,
	}
}

type recordingRunner struct {
	calls    int
	commands []string
	dirs     []string
	err      error
}

func (r *recordingRunner) Run(dir, command string, env []string) (string, string, error) {
	r.calls++
	r.commands = append(r.commands, command)
	r.dirs = append(r.dirs, dir)
	return "ok", "", r.err
}
