package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"reddington/internal/contributor"
	"reddington/internal/engine"
	"reddington/internal/protocol"
	"reddington/internal/server"
)

// KeySource loads the Ed25519 key that signs a project's result rows. It is the same shape as the worker's key source and
// is satisfied by it. The key never appears in a tool argument or a tool result: the person who starts the bridge chooses
// whether it has a key source at all.
type KeySource interface {
	Load(projectID string) (ed25519.PrivateKey, error)
}

var (
	functionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sha256Hex    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// maxReason is the longest reason a giveup may carry; the server enforces the same limit.
const maxReason = 200

// heldLease is a lease this bridge claimed. The server's signature stays here: the agent sees the lease, never the signature.
type heldLease struct {
	Lease     protocol.Lease
	Signature []byte
}

func (b *HTTPBackend) hold(l heldLease) {
	b.heldMu.Lock()
	defer b.heldMu.Unlock()
	if b.held == nil {
		b.held = map[string]heldLease{}
	}
	b.held[l.Lease.ID] = l
}

// holding returns the lease with this id when it was claimed through this bridge for this project and function.
func (b *HTTPBackend) holding(id, project, function string) (heldLease, error) {
	b.heldMu.Lock()
	defer b.heldMu.Unlock()
	l, ok := b.held[id]
	if !ok {
		return heldLease{}, fmt.Errorf("mcp: lease %q was not claimed through this bridge: call claim first", id)
	}
	if l.Lease.ProjectID != project || l.Lease.Function != function {
		return heldLease{}, fmt.Errorf("mcp: lease %q is for %s/%s, not %s/%s", id, l.Lease.ProjectID, l.Lease.Function, project, function)
	}
	return l, nil
}

func (b *HTTPBackend) listBands(args map[string]any) (map[string]any, error) {
	project := argString(args, "project")
	if project == "" {
		return nil, fmt.Errorf("mcp: project is required")
	}
	data, err := b.get("/bands?project=" + url.QueryEscape(project))
	if err != nil {
		return nil, err
	}
	return decodeObject(data, "bands")
}

func (b *HTTPBackend) packet(args map[string]any) (map[string]any, error) {
	project, function := argString(args, "project"), argString(args, "function")
	if project == "" || !functionName.MatchString(function) {
		return nil, fmt.Errorf("mcp: project and a valid function name are required")
	}
	data, err := b.get("/packet?" + url.Values{"project": {project}, "function": {function}}.Encode())
	if err != nil {
		return nil, err
	}
	return decodeObject(data, "packet")
}

func decodeObject(data []byte, what string) (map[string]any, error) {
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("mcp: bad %s response: %w", what, err)
	}
	return out, nil
}

// configHash finds the config hash of a project in the server's directory. A project with several generations needs the
// caller to name one.
func (b *HTTPBackend) configHash(project, given string) (string, error) {
	if given != "" {
		return given, nil
	}
	data, err := b.get("/projects")
	if err != nil {
		return "", err
	}
	var projects []struct {
		ProjectID  string `json:"project_id"`
		ConfigHash string `json:"config_hash"`
	}
	if err := json.Unmarshal(data, &projects); err != nil {
		return "", fmt.Errorf("mcp: bad project directory: %w", err)
	}
	var hashes []string
	for _, p := range projects {
		if p.ProjectID == project {
			hashes = append(hashes, p.ConfigHash)
		}
	}
	switch len(hashes) {
	case 0:
		return "", fmt.Errorf("mcp: the server has no project %q", project)
	case 1:
		return hashes[0], nil
	}
	return "", fmt.Errorf("mcp: project %q has %d config generations: pass the hash argument", project, len(hashes))
}

func (b *HTTPBackend) claim(args map[string]any) (map[string]any, error) {
	if !b.allow() {
		return nil, fmt.Errorf("mcp: rate limit exceeded for identity")
	}
	project, function := argString(args, "project"), argString(args, "function")
	if project == "" || !functionName.MatchString(function) {
		return nil, fmt.Errorf("mcp: project and a valid function name are required")
	}
	generator := argString(args, "generator")
	if generator == "" {
		generator = "author" // the agent writes the source itself; "flags" tries other switch sets on source that exists
	}
	hash, err := b.configHash(project, argString(args, "hash"))
	if err != nil {
		return nil, err
	}
	shards := 1 // a function is not split: its candidates are few, and an empty shard would leave it claimed with nothing tried
	lease := server.LeaseRequest{
		Project: project, Hash: hash, Generator: generator, Function: function, ContributorID: b.Identity, ShardCount: shards,
	}
	if id, key, required, err := b.contributorFor(project, hash); err != nil {
		return nil, err
	} else if required {
		lease.ContributorID, lease.SignedAtUnix = id, b.clock().Unix()
		if lease.Signature, err = signRequest(key, lease); err != nil {
			return nil, err
		}
	}
	data, err := b.post("/lease", lease)
	if err != nil {
		return nil, err
	}
	var signed struct {
		Lease     protocol.Lease `json:"lease"`
		Signature []byte         `json:"signature"`
	}
	if err := json.Unmarshal(data, &signed); err != nil {
		return nil, fmt.Errorf("mcp: bad lease response: %w", err)
	}
	b.hold(heldLease{Lease: signed.Lease, Signature: signed.Signature})
	return map[string]any{"lease": signed.Lease}, nil
}

// Scorer judges one candidate with the project's pinned gate. It is the worker's scorer: the bridge scores what the agent
// wrote the way the worker and the trusted verifier do, and the agent never supplies an outcome.
type Scorer interface {
	Score(ctx context.Context, key string, base map[string][]byte, c engine.Candidate) (engine.Outcome, error)
}

// Scoring is what the submit tool needs to score the agent's file.
type Scoring struct {
	// TreeDir is the agent's checkout. The agent writes its source at the path the packet names.
	TreeDir string
	// Base returns the part of the checkout the function's job sees, as a map of slash-separated relative paths to bytes.
	// source is the function's declared source path from its packet: the scope is src/, include/ and that file.
	Base func(source string) (map[string][]byte, error)
	// Scorer returns the scorer for one function of a project. run is the run data of the project's manifest, fetched for
	// this submission and verified with the bridge's pinned server key: the list digests the gate command is given come from
	// it.
	Scorer func(project, function string, run protocol.RunData) (Scorer, error)
}

// maxSource is the largest source file submit reads.
const maxSource = 1 << 20

// submit scores the source the agent wrote for a claimed function and sends one signed row with the result. The path of the
// file is the packet's source path (the agent may name it, but it must be that path), the row key is the SHA-256 of the file,
// and the outcome is the scorer's, never the agent's.
func (b *HTTPBackend) submit(args map[string]any) (map[string]any, error) {
	if b.Keys == nil && b.Contributors == nil {
		return nil, fmt.Errorf("mcp: submission is not enabled: the person who started the bridge has not given it a submission key source")
	}
	if b.Scoring == nil || b.Scoring.Scorer == nil || b.Scoring.Base == nil || b.Scoring.TreeDir == "" {
		return nil, fmt.Errorf("mcp: submission is not enabled: the bridge has no scorer (start it with the checkout, target and compiler options)")
	}
	if !b.allow() {
		return nil, fmt.Errorf("mcp: rate limit exceeded for identity")
	}
	project, function, id := argString(args, "project"), argString(args, "function"), argString(args, "lease_id")
	if !functionName.MatchString(function) || project == "" || id == "" {
		return nil, fmt.Errorf("mcp: project, function and lease_id are required")
	}
	held, err := b.holding(id, project, function)
	if err != nil {
		return nil, err
	}
	source, err := b.sourcePath(project, function, argString(args, "source"))
	if err != nil {
		return nil, err
	}
	text, err := readSource(b.Scoring.TreeDir, source)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(text)
	key := hex.EncodeToString(sum[:])
	base, err := b.Scoring.Base(source)
	if err != nil {
		return nil, fmt.Errorf("mcp: read the checkout: %w", err)
	}
	run, err := b.runData(project, held.Lease.ConfigHash)
	if err != nil {
		return nil, fmt.Errorf("mcp: scoring needs the project's manifest (nothing was submitted): %w", err)
	}
	scorer, err := b.Scoring.Scorer(project, function, run)
	if err != nil {
		return nil, fmt.Errorf("mcp: scorer: %w", err)
	}
	name := AuthorName(function)
	outcome, err := scorer.Score(context.Background(), key, base, engine.Candidate{
		Name: name, Kind: "author", Files: map[string][]byte{source: text},
	})
	if err != nil {
		return nil, fmt.Errorf("mcp: scoring failed (nothing was submitted): %w", err)
	}
	contributor := b.Identity
	id2, contributorKey, required, err := b.contributorFor(project, held.Lease.ConfigHash)
	if err != nil {
		return nil, err
	}
	var priv ed25519.PrivateKey
	if required {
		contributor, priv = id2, contributorKey
	} else {
		if b.Keys == nil {
			return nil, fmt.Errorf("mcp: submission is not enabled: the person who started the bridge has not given it a submission key source")
		}
		if priv, err = b.Keys.Load(project); err != nil {
			return nil, fmt.Errorf("mcp: no submission key for project %q", project)
		}
	}
	result := protocol.Result{
		LeaseID: held.Lease.ID, ProjectID: held.Lease.ProjectID, ConfigHash: held.Lease.ConfigHash, JobKey: held.Lease.JobKey,
		Function: function, ContributorID: contributor,
		Rows: []protocol.ResultRow{{
			Name: name, Key: key, Outcome: outcome.Outcome, Score: outcome.Score, BuildError: outcome.BuildError, ElapsedMS: outcome.ElapsedMS,
		}},
	}
	payload, err := protocol.CanonicalJSON(result)
	if err != nil {
		return nil, fmt.Errorf("mcp: canonicalise result: %w", err)
	}
	data, err := b.post("/result", struct {
		Lease          protocol.Lease  `json:"lease"`
		LeaseSignature []byte          `json:"lease_signature"`
		Result         protocol.Result `json:"result"`
		Signature      []byte          `json:"signature"`
	}{held.Lease, held.Signature, result, ed25519.Sign(priv, payload)})
	if err != nil {
		return nil, err
	}
	var accepted struct {
		Accepted int `json:"accepted"`
	}
	if err := json.Unmarshal(data, &accepted); err != nil {
		return nil, fmt.Errorf("mcp: bad result response: %w", err)
	}
	return map[string]any{"accepted": accepted.Accepted, "outcome": outcome.Outcome, "key": key}, nil
}

// AuthorName is the name of the row an agent's source for a function is sent under.
func AuthorName(function string) string { return "author:" + function }

// sourcePath asks the server where the function's source belongs and checks the agent's own idea of it, when given.
func (b *HTTPBackend) sourcePath(project, function, given string) (string, error) {
	data, err := b.get("/packet?" + url.Values{"project": {project}, "function": {function}}.Encode())
	if err != nil {
		return "", err
	}
	var packet struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(data, &packet); err != nil || !plainRelativePath(packet.Source) {
		return "", fmt.Errorf("mcp: the server gave no usable source path for %s", function)
	}
	if given != "" && given != packet.Source {
		return "", fmt.Errorf("mcp: write the source at %s, the path the packet names, not %q", packet.Source, given)
	}
	return packet.Source, nil
}

// evalSymlinks follows links in a path; tests replace it to stand in for a link on a platform that cannot make one.
var evalSymlinks = filepath.EvalSymlinks

// plainRelativePath accepts only a relative, forward-slash, normalised path with no "." or ".." element, no backslash, no
// drive or colon, and no home-directory form. The server supplies it, so it is never trusted.
func plainRelativePath(p string) bool {
	return p != "" && p != "." && fs.ValidPath(p) && p == path.Clean(p) && !strings.ContainsAny(p, `\:`) && !strings.HasPrefix(p, "~")
}

// readSource reads one regular file below dir. A path that is not plain, a file that is a link, and a path whose directories
// resolve outside dir are refused, so a hostile server cannot make the bridge read other files.
func readSource(dir, source string) ([]byte, error) {
	if !plainRelativePath(source) {
		return nil, fmt.Errorf("mcp: %q is not a plain path inside the checkout", source)
	}
	root, err := evalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("mcp: resolve the checkout: %w", err)
	}
	full := filepath.Join(dir, filepath.FromSlash(source))
	parent, err := evalSymlinks(filepath.Dir(full))
	if err != nil {
		return nil, fmt.Errorf("mcp: write your source at %s in the checkout first: %w", source, err)
	}
	if rel, err := filepath.Rel(root, filepath.Join(parent, filepath.Base(full))); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("mcp: %s resolves outside the checkout", source)
	}
	info, err := os.Lstat(full)
	if err != nil {
		return nil, fmt.Errorf("mcp: write your source at %s in the checkout first: %w", source, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("mcp: %s is not a regular file", source)
	}
	if info.Size() > maxSource {
		return nil, fmt.Errorf("mcp: %s is larger than %d bytes", source, maxSource)
	}
	text, err := os.ReadFile(full) //nolint:gosec // G304: the path is the packet's source path below the bridge's own checkout, checked above
	if err != nil {
		return nil, fmt.Errorf("mcp: read %s: %w", source, err)
	}
	return text, nil
}

func (b *HTTPBackend) giveup(args map[string]any) (map[string]any, error) {
	project, function, id := argString(args, "project"), argString(args, "function"), argString(args, "lease_id")
	reason, closest := argString(args, "reason"), argString(args, "closest_source_sha256")
	if !functionName.MatchString(function) || project == "" || id == "" {
		return nil, fmt.Errorf("mcp: project, function and lease_id are required")
	}
	if !oneLine(reason, maxReason) {
		return nil, fmt.Errorf("mcp: reason must be one line of at most %d characters", maxReason)
	}
	if closest != "" && !sha256Hex.MatchString(closest) {
		return nil, fmt.Errorf("mcp: closest_source_sha256 must be 64 hex digits; send a hash, never the source")
	}
	held, err := b.holding(id, project, function)
	if err != nil {
		return nil, err
	}
	req := server.GiveupRequest{
		Project: project, Hash: held.Lease.ConfigHash, Function: function, LeaseID: id, Reason: reason,
		ClosestSourceSHA256: closest, ContributorID: b.Identity,
	}
	if cid, key, required, err := b.contributorFor(project, held.Lease.ConfigHash); err != nil {
		return nil, err
	} else if required {
		req.ContributorID, req.SignedAtUnix = cid, b.clock().Unix()
		if req.Signature, err = signRequest(key, req); err != nil {
			return nil, err
		}
	}
	data, err := b.post("/giveup", req)
	if err != nil {
		return nil, err
	}
	return decodeObject(data, "giveup")
}

// status reports the server's health, how many candidates sit in the outbox, and the leases this bridge holds.
func (b *HTTPBackend) status(args map[string]any) (map[string]any, error) {
	base, err := b.checkStatus(args)
	if err != nil {
		return nil, err
	}
	b.heldMu.Lock()
	held := make([]heldLease, 0, len(b.held))
	for _, l := range b.held {
		held = append(held, l)
	}
	b.heldMu.Unlock()
	sort.Slice(held, func(i, j int) bool { return held[i].Lease.ID < held[j].Lease.ID })
	leases := make([]map[string]any, 0, len(held))
	for _, l := range held {
		leases = append(leases, map[string]any{
			"lease_id": l.Lease.ID, "project": l.Lease.ProjectID, "function": l.Lease.Function, "expires_at_unix": l.Lease.ExpiresAtUnix,
		})
	}
	base["leases"] = leases
	return base, nil
}

// oneLine reports whether s is non-empty printable text on one line of at most limit characters.
func oneLine(s string, limit int) bool {
	if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > limit {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (b *HTTPBackend) clock() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// signRequest signs a lease or giveup request with the contributor key; the shared code is in internal/contributor.
func signRequest(key ed25519.PrivateKey, request any) ([]byte, error) {
	return contributor.SignRequest(key, request)
}

// contributorFor says whether the project wants requests signed by a connected contributor, and if so returns the identity.
// When it does and the person has not connected, the error says how. A project that does not require keys is served as
// before, with the plain identity and no signature.
func (b *HTTPBackend) contributorFor(project, hash string) (id string, key ed25519.PrivateKey, required bool, err error) {
	data, err := b.get("/projects")
	if err != nil {
		return "", nil, false, err
	}
	var projects []struct {
		ProjectID              string `json:"project_id"`
		ConfigHash             string `json:"config_hash"`
		RequireContributorKeys bool   `json:"require_contributor_keys"`
	}
	if err := json.Unmarshal(data, &projects); err != nil {
		return "", nil, false, fmt.Errorf("mcp: bad project directory: %w", err)
	}
	for _, p := range projects {
		if p.ProjectID == project && p.ConfigHash == hash {
			required = p.RequireContributorKeys
		}
	}
	if !required {
		return "", nil, false, nil
	}
	if b.Contributors != nil {
		if cid, ckey, ok := b.Contributors.Load(project); ok {
			return cid, ckey, true, nil
		}
	}
	return "", nil, true, fmt.Errorf("mcp: project %q requires a connected contributor key: run: reddington-mcp connect --server %s --project %s --label <name>",
		project, b.ServerURL, project)
}
