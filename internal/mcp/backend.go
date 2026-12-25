package mcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"reddington/internal/metrics"
	"reddington/internal/protocol"
)

// HTTPBackend implements the Tier 1 tool set against a Reddington server.
// Agents can read public data and queue candidate rows, but they cannot verify
// a match, sign a submission, obtain a PR token or receive match credit.
type HTTPBackend struct {
	Client     *http.Client
	ServerURL  string
	ServerKey  ed25519.PublicKey // pinned manifest/metrics signing key
	Identity   string            // human-readable git identity, never a credential
	PriorPath  string            // optional JSONL prior store
	OutboxPath string            // optional JSONL candidate outbox
	Limiter    *RateLimiter
	// Keys signs result rows for the submit tool. Nil leaves submission off.
	Keys KeySource
	// Scoring lets the submit tool score the agent's source. Nil leaves submission off.
	Scoring *Scoring
	// Contributors holds the identity the person got by running "reddington-mcp connect". A project that requires
	// contributor keys is served with it: requests carry the server-assigned id and are signed with that key.
	Contributors *ContributorStore
	// Now is the clock for signed requests; time.Now when nil.
	Now func() time.Time

	heldMu sync.Mutex
	held   map[string]heldLease
}

// Call dispatches one allowlisted tool. Unknown names are refused before any
// backend work happens.
func (b *HTTPBackend) Call(name string, args map[string]any) (map[string]any, error) {
	if !isAllowed(name) {
		return nil, fmt.Errorf("mcp: forbidden tool %q", name)
	}
	if _, ok := args["token"]; ok {
		return nil, fmt.Errorf("mcp: credentials are not accepted as tool arguments")
	}
	switch name {
	case "list_projects":
		return b.listProjects(args)
	case "read_manifest":
		return b.readManifest(args)
	case "get_metrics":
		return b.getMetrics(args)
	case "recall_prior":
		return b.recallPrior(args)
	case "claim_job":
		return b.claimJob(args)
	case "submit_candidate":
		return b.submitCandidate(args)
	case "check_status":
		return b.checkStatus(args)
	case "status":
		return b.status(args)
	case "list_bands":
		return b.listBands(args)
	case "claim":
		return b.claim(args)
	case "packet":
		return b.packet(args)
	case "submit":
		return b.submit(args)
	case "giveup":
		return b.giveup(args)
	default:
		return nil, fmt.Errorf("mcp: unimplemented tool %q", name)
	}
}

func (b *HTTPBackend) client() *http.Client {
	if b.Client != nil {
		return b.Client
	}
	return http.DefaultClient
}

func (b *HTTPBackend) baseURL() (string, error) {
	raw := strings.TrimRight(b.ServerURL, "/")
	if raw == "" {
		return "", fmt.Errorf("mcp: no server URL configured")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("mcp: server URL must be http(s)://host")
	}
	return raw, nil
}

func (b *HTTPBackend) get(path string) ([]byte, error) {
	base, err := b.baseURL()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp: server returned %d for %s", resp.StatusCode, path)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func (b *HTTPBackend) post(path string, body any) ([]byte, error) {
	base, err := b.baseURL()
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+path, strings.NewReader(string(encoded)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp: server returned %d for %s", resp.StatusCode, path)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func (b *HTTPBackend) verify(data []byte) ([]byte, error) {
	if len(b.ServerKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("mcp: no pinned server key")
	}
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("mcp: bad signed envelope: %w", err)
	}
	payload, err := protocol.VerifyEnvelope(b.ServerKey, env)
	if err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	return payload, nil
}

func argString(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func argInt(args map[string]any, key string) int {
	switch v := args[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

func (b *HTTPBackend) listProjects(_ map[string]any) (map[string]any, error) {
	data, err := b.get("/projects")
	if err != nil {
		return nil, err
	}
	var projects []map[string]any
	if err := json.Unmarshal(data, &projects); err != nil {
		return nil, fmt.Errorf("mcp: bad project directory: %w", err)
	}
	return map[string]any{"projects": projects}, nil
}

func (b *HTTPBackend) readManifest(args map[string]any) (map[string]any, error) {
	project, hash := argString(args, "project"), argString(args, "hash")
	if project == "" || hash == "" {
		return nil, fmt.Errorf("mcp: project and hash are required")
	}
	data, err := b.get("/manifest?project=" + url.QueryEscape(project) + "&hash=" + url.QueryEscape(hash))
	if err != nil {
		return nil, err
	}
	payload, err := b.verify(data)
	if err != nil {
		return nil, err
	}
	var manifest map[string]any
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return nil, fmt.Errorf("mcp: bad manifest payload: %w", err)
	}
	return map[string]any{"manifest": manifest, "verified": true}, nil
}

// runData fetches the manifest of one project generation, verifies it with the pinned server key and returns its run data.
// It is fetched for every submission, because the coordinator's base moves while the bridge runs.
func (b *HTTPBackend) runData(project, hash string) (protocol.RunData, error) {
	data, err := b.get("/manifest?project=" + url.QueryEscape(project) + "&hash=" + url.QueryEscape(hash))
	if err != nil {
		return protocol.RunData{}, err
	}
	payload, err := b.verify(data)
	if err != nil {
		return protocol.RunData{}, err
	}
	var manifest protocol.Manifest
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return protocol.RunData{}, fmt.Errorf("mcp: bad manifest payload: %w", err)
	}
	if manifest.ProjectID != project || manifest.ConfigHash != hash {
		return protocol.RunData{}, fmt.Errorf("mcp: the manifest is for another project or config hash")
	}
	return manifest.RunData(), nil
}

func (b *HTTPBackend) getMetrics(args map[string]any) (map[string]any, error) {
	query := ""
	if project := argString(args, "project"); project != "" {
		query += "?project=" + url.QueryEscape(project)
	}
	if hash := argString(args, "hash"); hash != "" {
		if query == "" {
			query = "?"
		} else {
			query += "&"
		}
		query += "hash=" + url.QueryEscape(hash)
	}
	data, err := b.get("/metrics" + query)
	if err != nil {
		return nil, err
	}
	payload, err := b.verify(data)
	if err != nil {
		return nil, err
	}
	var feed map[string]any
	if err := json.Unmarshal(payload, &feed); err != nil {
		return nil, fmt.Errorf("mcp: bad metrics payload: %w", err)
	}
	return map[string]any{"metrics": feed, "verified": true}, nil
}

func (b *HTTPBackend) recallPrior(args map[string]any) (map[string]any, error) {
	out := []metrics.Prior{}
	if b.PriorPath == "" {
		return map[string]any{"priors": out}, nil
	}
	data, err := os.ReadFile(b.PriorPath)
	if err != nil {
		return nil, fmt.Errorf("mcp: read priors: %w", err)
	}
	var priors []metrics.Prior
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var p metrics.Prior
		if err := json.Unmarshal([]byte(line), &p); err != nil {
			return nil, fmt.Errorf("mcp: malformed prior line: %w", err)
		}
		priors = append(priors, p)
	}
	project, hash, input := argString(args, "project"), argString(args, "hash"), argString(args, "input")
	for _, p := range metrics.FilterPriors(priors, project, hash) {
		if input == "" || p.InputHash == input {
			out = append(out, p)
		}
	}
	return map[string]any{"priors": out}, nil
}

type leaseRequest struct {
	Project       string `json:"project"`
	Hash          string `json:"hash"`
	Generator     string `json:"generator"`
	ContributorID string `json:"contributor_id"`
	ShardCount    int    `json:"shard_count,omitempty"`
}

func (b *HTTPBackend) claimJob(args map[string]any) (map[string]any, error) {
	if !b.allow() {
		return nil, fmt.Errorf("mcp: rate limit exceeded for identity")
	}
	project, hash, generator := argString(args, "project"), argString(args, "hash"), argString(args, "generator")
	if project == "" || hash == "" || generator == "" {
		return nil, fmt.Errorf("mcp: project, hash and generator are required")
	}
	data, err := b.post("/lease", leaseRequest{
		Project: project, Hash: hash, Generator: generator,
		ContributorID: b.Identity, ShardCount: argInt(args, "shard_count"),
	})
	if err != nil {
		return nil, err
	}
	var response struct {
		Lease map[string]any `json:"lease"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return nil, fmt.Errorf("mcp: bad lease response: %w", err)
	}
	// The signature is deliberately omitted: agents cannot submit results.
	return map[string]any{"lease": response.Lease}, nil
}

func (b *HTTPBackend) submitCandidate(args map[string]any) (map[string]any, error) {
	if !b.allow() {
		return nil, fmt.Errorf("mcp: rate limit exceeded for identity")
	}
	key := argString(args, "key")
	if key == "" || b.OutboxPath == "" {
		return nil, fmt.Errorf("mcp: key and candidate outbox are required")
	}
	row := map[string]any{
		"project":        argString(args, "project"),
		"config_hash":    argString(args, "hash"),
		"job_key":        argString(args, "job_key"),
		"lease_id":       argString(args, "lease_id"),
		"name":           argString(args, "name"),
		"key":            key,
		"score":          argInt(args, "score"),
		"shape":          argString(args, "shape"),
		"contributor_id": b.Identity,
	}
	line, err := json.Marshal(row)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(b.OutboxPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("mcp: open outbox: %w", err)
	}
	line = append(line, '\n')
	_, writeErr := f.Write(line)
	closeErr := f.Close()
	if writeErr != nil {
		return nil, fmt.Errorf("mcp: write outbox: %w", writeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("mcp: close outbox: %w", closeErr)
	}
	return map[string]any{"queued": true, "key": key}, nil
}

func (b *HTTPBackend) checkStatus(_ map[string]any) (map[string]any, error) {
	status := "unavailable"
	if data, err := b.get("/health"); err == nil {
		var h struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(data, &h) == nil {
			status = h.Status
		}
	}
	queued := 0
	if b.OutboxPath != "" {
		if data, err := os.ReadFile(b.OutboxPath); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.TrimSpace(line) != "" {
					queued++
				}
			}
		}
	}
	return map[string]any{"server": status, "queued": queued}, nil
}

func (b *HTTPBackend) allow() bool {
	if b.Limiter == nil {
		return true
	}
	return b.Limiter.Allow(b.Identity)
}

// RateLimiter is a fixed-window limiter keyed by contributor identity.
type RateLimiter struct {
	Max    int
	Window int // seconds
	mu     sync.Mutex
	hits   map[string][]time.Time
}

// Allow records one call and refuses when the identity exceeds its window.
func (r *RateLimiter) Allow(key string) bool {
	if r == nil || r.Max <= 0 {
		return true
	}
	window := r.Window
	if window <= 0 {
		window = 60
	}
	now := time.Now()
	cutoff := now.Add(-time.Duration(window) * time.Second)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hits == nil {
		r.hits = make(map[string][]time.Time)
	}
	recent := r.hits[key][:0]
	for _, t := range r.hits[key] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= r.Max {
		r.hits[key] = recent
		return false
	}
	r.hits[key] = append(recent, now)
	return true
}
