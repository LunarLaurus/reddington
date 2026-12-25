// Package worker is the contributor-side contribution loop. It reads a
// project's public config, claims a signed shard from the real server,
// generates deterministic permute candidates, scores them with the shared
// outcome helpers and submits compact signed result rows. Candidate bodies
// never leave the contributor's machine.
package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"reddington/internal/adapters/bh"
	"reddington/internal/config"
	"reddington/internal/contributor"
	"reddington/internal/engine"
	"reddington/internal/platform"
	"reddington/internal/protocol"
	"reddington/internal/server"
	"reddington/internal/shard"
	"reddington/internal/treescope"
)

// DefaultGenerator is the only generator this worker implements. Other names
// in a config are deliberately rejected instead of silently skipped.
const DefaultGenerator = "permute"

// DefaultFuncBytesGenerator is the generator a func-bytes run uses when none is named: permute and the solve kinds rewrite
// files of the whole tree, which a function-scoped project does not allow.
const DefaultFuncBytesGenerator = "flags"

// defaultGenerator is the generator a run uses when none is named. A ROM project uses permute. A func-bytes project uses
// the first generator its config declares, and flags only when it declares none: flags takes its switch sets from the project's matched
// list, so a project that declares its own generators is handed those first.
func defaultGenerator(cfg *config.Config) string {
	if cfg.Build.MatchGate != config.MatchGateFuncBytes {
		return DefaultGenerator
	}
	if len(cfg.Work.Generators) > 0 {
		return cfg.Work.Generators[0]
	}
	return DefaultFuncBytesGenerator
}

const maxResponseBytes = 1 << 20

// SubmissionGate optionally filters rows before submission. It can only
// withhold a row; it can never grant credit or grant a match. The server and
// the trusted verifier remain authoritative.
type SubmissionGate interface {
	Allow(row protocol.ResultRow, candidate engine.Candidate) bool
}

// Options configures one worker run. Keys is resolved at submission time;
// the key itself is never stored in Options' config or written to disk here.
type Options struct {
	// AllowHTTP accepts a plain http server URL on a private network (see config.HTTPHostAllowed).
	AllowHTTP bool

	ConfigPath    string
	TreeDir       string
	ServerURL     string
	ProjectID     string // optional override; defaults to the config's declared id
	ContributorID string
	Generator     string // empty means permute
	// Function names the function to work on. Required (and only used) when the config's match gate is func-bytes.
	Function string
	// Scorer overrides how candidates are scored. Nil means the default for the config's match gate.
	Scorer Scorer
	// Target and CompilerDir feed the default func-bytes scorer: the executable to match and the unpacked compiler.
	Target      string
	CompilerDir string
	// FunctionsFile is the function list on this machine. It must lie outside the scratch tree. Its SHA-256 must be the one
	// the coordinator's signed manifest serves for the list at its base commit; the gate checks it again before it reads it.
	FunctionsFile string
	// SymbolsFile is the symbol map on this machine, outside the scratch tree. A config that names work.symbols needs it; its
	// SHA-256 must be the one the manifest serves for the symbol map.
	SymbolsFile string
	// OpenList says FunctionsFile is the list of open functions (config work.open), not the matched list: it is checked
	// against the manifest's digest of the open list.
	OpenList bool
	Client   *http.Client
	Keys     KeySource
	// Contributors holds the identity the person got from "reddington-worker connect". A project that requires contributor
	// keys is worked with it: the lease request and the result carry the server-assigned id and are signed with that key.
	// For any other project it is not used and Keys signs as before.
	Contributors *contributor.Store
	Gate         SubmissionGate

	// served is the run data of the manifest the run verified: Run sets it, and every list the run reads is checked against
	// it. It is never taken from the config or from the caller.
	served protocol.RunData
}

// Result is the public outcome of a run. Candidates are local only: they are
// retained in memory so a trusted processor can verify the claimed row, but
// they are never transmitted to the server.
type Result struct {
	ProjectID      string
	ConfigHash     string
	ContributorID  string
	Config         *config.Config
	Lease          protocol.Lease
	LeaseSignature []byte
	Rows           []protocol.ResultRow
	MatchKeys      []string
	Candidates     map[string]engine.Candidate
	Accepted       int
	Submitted      bool
	// Why is the generator's reason for having no candidates, when it gives one (the seeds generator names the shape no
	// reader takes). A run that generated nothing claimed no lease, so Lease is empty then.
	Why string
	// RunData is the base commit and the list digests of the manifest the run verified. The trusted processor checks the
	// lists against it, so a run and its verification use one manifest.
	RunData protocol.RunData
}

// explainer is implemented by a generator that can say why it has no candidates.
type explainer interface{ Why() string }

type entry struct {
	row       protocol.ResultRow
	candidate engine.Candidate
	base      []byte
}

// Run executes the whole contributor loop. It fails closed on a bad config,
// an unverifiable manifest or lease, an empty tree or a rejected submission.
func Run(ctx context.Context, opts Options) (Result, error) {
	if err := validateOptions(opts); err != nil {
		return Result{}, err
	}
	cfg, err := config.LoadWith(opts.ConfigPath, config.Options{AllowHTTP: opts.AllowHTTP})
	if err != nil {
		return Result{}, err
	}
	configHash, err := config.ConfigHash(cfg)
	if err != nil {
		return Result{}, err
	}
	projectID := opts.ProjectID
	if projectID == "" {
		projectID = cfg.Project.ID
	}
	generator := opts.Generator
	if generator == "" {
		generator = defaultGenerator(cfg)
	}
	if !containsString(cfg.Work.Generators, generator) {
		return Result{}, fmt.Errorf("worker: config does not declare generator %q", generator)
	}
	if cfg.Build.MatchGate == config.MatchGateFuncBytes && opts.Target != "" {
		// Before the network and before any candidate is scored: a run against another file proves nothing.
		if err := checkTarget(cfg, opts.Target); err != nil {
			return Result{}, err
		}
	}
	serverURL := opts.ServerURL
	if serverURL == "" {
		serverURL = cfg.Server.URL
	}
	serverURL, err = normalizeServerURL(serverURL, opts.AllowHTTP)
	if err != nil {
		return Result{}, err
	}

	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	// The manifest is verified (with the config's [server] public_key when it declares one) before anything in it is used.
	manifest, serverPub, err := fetchManifest(ctx, client, serverURL, projectID, configHash, cfg.Server.PublicKey)
	if err != nil {
		return Result{}, err
	}
	opts.served = manifest.RunData()
	funcBytes := cfg.Build.MatchGate == config.MatchGateFuncBytes
	if funcBytes && opts.Function == "" {
		return Result{}, errors.New("worker: a func-bytes project needs Options.Function")
	}
	var base map[string][]byte
	if funcBytes {
		// A func-bytes job sees the function's scope (src/, include/ and its declared source), never the whole checkout.
		source, err := functionSource(generator, cfg, opts)
		if err != nil {
			return Result{}, err
		}
		base, err = treescope.Load(opts.TreeDir, source)
		if err != nil {
			return Result{}, fmt.Errorf("worker: read the function's scope of the tree: %w", err)
		}
	} else {
		base, err = LoadTree(opts.TreeDir)
		if err != nil {
			return Result{}, err
		}
	}
	gen, err := newGenerator(generator, base, cfg, opts)
	if err != nil {
		return Result{}, fmt.Errorf("worker: generator %q is not implemented: %w", generator, err)
	}
	// Everything that can fail without the server is done before a lease is claimed: a worker that claimed a function and
	// then found it had no source would leave the function claimed with nothing tried.
	// A function's candidates (a handful of switch sets, or one source) are not split into shards: with the project's shard
	// count most leases would be empty and the function would stay claimed with nothing tried.
	shardCount := cfg.Work.ShardCount
	if cfg.Build.MatchGate == config.MatchGateFuncBytes {
		shardCount = 1
	}
	// A func-bytes function is one shard, so its candidates are known before any lease: generate them first. A function that
	// yields none claims no lease and submits nothing, instead of staying claimed for the lease's duration with nothing tried.
	var candidates []engine.Candidate
	if funcBytes {
		candidates, err = gen.Generate(treeHash(base), 0, 1)
		if err != nil {
			return Result{}, fmt.Errorf("worker: generate %s candidates: %w", generator, err)
		}
		if len(candidates) == 0 {
			result := Result{ProjectID: projectID, ConfigHash: configHash, Config: cfg, RunData: opts.served}
			if why, ok := gen.(explainer); ok {
				result.Why = why.Why()
			}
			return result, nil
		}
	}
	// With contributor keys required, the identity is found, or the run stops, before the first request to /lease.
	who, err := contributorIdentity(ctx, client, serverURL, projectID, configHash, opts)
	if err != nil {
		return Result{}, err
	}
	contributorID := opts.ContributorID
	if who != nil {
		contributorID = who.id
	}
	lease, leaseSignature, err := claimLease(ctx, client, serverURL, projectID, configHash, generator, opts.Function, shardCount, contributorID, who)
	if err != nil {
		return Result{}, err
	}
	if err := checkLease(lease, leaseSignature, serverPub, projectID, configHash, generator, opts.Function); err != nil {
		return Result{}, err
	}

	if funcBytes && (lease.ShardCount != 1 || lease.ShardIndex != 0) {
		return Result{}, fmt.Errorf("worker: lease is for shard %d of %d, but a func-bytes function is one shard", lease.ShardIndex, lease.ShardCount)
	}
	if !funcBytes {
		candidates, err = gen.Generate(treeHash(base), lease.ShardIndex, lease.ShardCount)
		if err != nil {
			return Result{}, fmt.Errorf("worker: generate %s candidates: %w", generator, err)
		}
	}

	result := Result{
		ProjectID: projectID, ConfigHash: configHash, ContributorID: contributorID,
		Config: cfg, Lease: lease, LeaseSignature: append([]byte(nil), leaseSignature...),
		Candidates: make(map[string]engine.Candidate, len(candidates)),
		RunData:    opts.served,
	}
	entries := make([]entry, 0, len(candidates))
	if funcBytes {
		scorer := opts.Scorer
		if scorer == nil {
			def, err := defaultFuncBytesScorer(cfg, opts)
			if err != nil {
				return Result{}, err
			}
			scorer = def
		}
		done, err := scoreAll(ctx, scorer, cfg.Work.Salt, base, candidates,
			cfg.Toolchain.CompilerDirSHA256, cfg.Toolchain.CompilerID)
		if err != nil {
			return Result{}, err
		}
		entries, result.Candidates, result.MatchKeys = done.entries, done.candidates, done.matchKeys
		candidates = nil // already scored: skip the text-distance loop below
	}
	for _, candidate := range candidates {
		path := firstPath(candidate.Files)
		key := shard.CandidateKey(cfg.Work.Salt, candidate.Name, base, candidate.Files)
		if _, duplicate := result.Candidates[key]; duplicate {
			return Result{}, fmt.Errorf("worker: duplicate candidate key %s", key)
		}
		scored := bh.ScoreOutcome(key, candidate.Name, base[path], candidate.Files[path])
		row := protocol.ResultRow{
			Name:          scored.Name,
			Key:           scored.Key,
			Outcome:       scored.Outcome,
			Score:         scored.Score,
			Cached:        scored.Cached,
			Shape:         scored.Shape,
			BuildError:    scored.BuildError,
			Regression:    scored.Regression,
			ElapsedMS:     scored.ElapsedMS,
			ToolchainHash: cfg.Toolchain.CompilerDirSHA256,
			CompilerID:    cfg.Toolchain.CompilerID,
		}
		result.Candidates[key] = candidate
		entries = append(entries, entry{row: row, candidate: candidate, base: base[path]})
	}
	if len(entries) == 0 {
		return result, nil // an empty shard has nothing to claim or submit
	}

	// Exactly one candidate is claimed as a match: the one closest to base,
	// with deterministic tie-breaking. A claim is not a verdict; the trusted
	// verifier decides whether a PR may be opened.
	if !funcBytes {
		best := bestEntry(entries)
		entries[best].row.Outcome = "match"
		result.MatchKeys = []string{entries[best].row.Key}
	}

	if opts.Gate != nil {
		kept := make([]entry, 0, len(entries))
		for _, item := range entries {
			if opts.Gate.Allow(item.row, item.candidate) {
				kept = append(kept, item)
			}
		}
		entries = kept
	}
	if len(entries) == 0 {
		return result, nil // gate rejected everything: no POST /result at all
	}
	matchKeys := make([]string, 0, len(result.MatchKeys))
	for _, key := range result.MatchKeys {
		for _, item := range entries {
			if item.row.Key == key {
				matchKeys = append(matchKeys, key)
				break
			}
		}
	}
	result.MatchKeys = matchKeys

	rows := make([]protocol.ResultRow, 0, len(entries))
	for _, item := range entries {
		rows = append(rows, item.row)
	}
	result.Rows = rows

	var priv ed25519.PrivateKey
	if who != nil {
		priv = who.key
	} else if priv, err = opts.Keys.Load(projectID); err != nil {
		return Result{}, err
	}
	submission := protocol.Result{
		LeaseID:       lease.ID,
		ProjectID:     projectID,
		ConfigHash:    configHash,
		JobKey:        lease.JobKey,
		Function:      lease.Function,
		ContributorID: contributorID,
		Rows:          rows,
	}
	payload, err := protocol.CanonicalJSON(submission)
	if err != nil {
		return Result{}, fmt.Errorf("worker: canonicalise result: %w", err)
	}
	request := server.ResultRequest{
		Lease:          lease,
		LeaseSignature: append([]byte(nil), leaseSignature...),
		Result:         submission,
		Signature:      ed25519.Sign(priv, payload),
	}
	var accepted server.ResultResponse
	if err := postJSON(ctx, client, serverURL+"/result", request, &accepted); err != nil {
		return Result{}, fmt.Errorf("worker: submit result: %w", err)
	}
	if accepted.Accepted != len(rows) {
		return Result{}, fmt.Errorf("worker: server accepted %d of %d rows", accepted.Accepted, len(rows))
	}
	result.Accepted = accepted.Accepted
	result.Submitted = true
	return result, nil
}

func validateOptions(opts Options) error {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return errors.New("worker: config path required")
	}
	if strings.TrimSpace(opts.TreeDir) == "" {
		return errors.New("worker: base tree path required")
	}
	// With a contributor identity store the name and the project key may be absent: a project that requires contributor keys
	// needs neither (the server assigns the id and the contributor key signs). contributorIdentity asks for them again when the
	// project turns out not to require keys.
	if opts.Contributors == nil {
		if strings.TrimSpace(opts.ContributorID) == "" {
			return errors.New("worker: contributor id required")
		}
		if opts.Keys == nil {
			return errors.New("worker: submission key source required")
		}
	}
	return nil
}

// FetchManifest reads and verifies the coordinator's signed manifest for one project and config hash. It is the read-only
// path the worker uses before it claims work, exported for tools that need what the registration declares, such as the
// labels of a landing's pull request. The signature is checked with the key the manifest carries; FetchManifestPinned also
// requires that key to be a given one.
func FetchManifest(ctx context.Context, client *http.Client, serverURL, projectID, configHash string) (protocol.Manifest, error) {
	manifest, _, err := fetchManifest(ctx, client, serverURL, projectID, configHash, "")
	return manifest, err
}

// FetchManifestPinned is FetchManifest that, when pin is not empty (base64 of a 32-byte Ed25519 key, as a config's
// [server] public_key), refuses a manifest signed with any other key.
func FetchManifestPinned(ctx context.Context, client *http.Client, serverURL, projectID, configHash, pin string) (protocol.Manifest, error) {
	manifest, _, err := fetchManifest(ctx, client, serverURL, projectID, configHash, pin)
	return manifest, err
}

// FetchRunData reads and verifies the manifest of the project cfg describes, as Run does before it claims work, and returns
// its run data: the coordinator's base commit and the SHA-256 of each list at it. The server URL (serverURL, else the
// config's) must pass Run's rules; the signature is checked, with the config's [server] public_key when it declares one,
// before anything in the manifest is read; the manifest must be the project's (projectID, else the config's [project] id)
// and the config's hash. The worker container uses it to check out the base and check the lists before each run.
func FetchRunData(ctx context.Context, client *http.Client, cfg *config.Config, serverURL, projectID string, allowHTTP bool) (protocol.RunData, error) {
	configHash, err := config.ConfigHash(cfg)
	if err != nil {
		return protocol.RunData{}, err
	}
	if projectID == "" {
		projectID = cfg.Project.ID
	}
	if serverURL == "" {
		serverURL = cfg.Server.URL
	}
	if serverURL, err = normalizeServerURL(serverURL, allowHTTP); err != nil {
		return protocol.RunData{}, err
	}
	if client == nil {
		client = http.DefaultClient
	}
	manifest, _, err := fetchManifest(ctx, client, serverURL, projectID, configHash, cfg.Server.PublicKey)
	if err != nil {
		return protocol.RunData{}, err
	}
	return manifest.RunData(), nil
}

// decodeKeyPin decodes a [server] public_key: base64, padded or not, of a 32-byte Ed25519 key. An empty pin is nil.
func decodeKeyPin(pin string) (ed25519.PublicKey, error) {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(pin)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(pin)
	}
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("worker: the config's [server] public_key is not base64 of a 32-byte Ed25519 key")
	}
	return ed25519.PublicKey(raw), nil
}

func fetchManifest(ctx context.Context, client *http.Client, serverURL, projectID, configHash, pin string) (protocol.Manifest, ed25519.PublicKey, error) {
	pinned, err := decodeKeyPin(pin)
	if err != nil {
		return protocol.Manifest{}, nil, err
	}
	endpoint := serverURL + "/manifest?project=" + url.QueryEscape(projectID) + "&hash=" + url.QueryEscape(configHash)
	var env protocol.SignedEnvelope
	if err := getJSON(ctx, client, endpoint, &env); err != nil {
		return protocol.Manifest{}, nil, fmt.Errorf("worker: fetch manifest: %w", err)
	}
	// The server key is inside the signed payload, not a separate field.
	var signed struct {
		ServerPublicKey string `json:"server_public_key"`
	}
	if err := json.Unmarshal(env.Payload, &signed); err != nil {
		return protocol.Manifest{}, nil, errors.New("worker: decode signed manifest payload")
	}
	pub, err := base64.StdEncoding.DecodeString(signed.ServerPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return protocol.Manifest{}, nil, errors.New("worker: manifest has an invalid server key")
	}
	if pinned != nil && !pinned.Equal(ed25519.PublicKey(pub)) {
		return protocol.Manifest{}, nil, fmt.Errorf("worker: the manifest is signed with the key %s, but the config's [server] "+
			"public_key is %s: refusing it", base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(pinned))
	}
	payload, err := protocol.VerifyEnvelope(ed25519.PublicKey(pub), env)
	if err != nil {
		return protocol.Manifest{}, nil, fmt.Errorf("worker: verify manifest: %w", err)
	}
	var manifest protocol.Manifest
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return protocol.Manifest{}, nil, errors.New("worker: decode manifest")
	}
	if manifest.ProjectID != projectID || manifest.ConfigHash != configHash {
		return protocol.Manifest{}, nil, errors.New("worker: manifest identity mismatch: stale or hostile work")
	}
	return manifest, ed25519.PublicKey(pub), nil
}

func claimLease(ctx context.Context, client *http.Client, serverURL, projectID, configHash, generator, function string, shardCount int, contributorID string, who *identity) (protocol.Lease, []byte, error) {
	request := server.LeaseRequest{
		Project: projectID, Hash: configHash, Generator: generator, Function: function,
		ContributorID: contributorID, ShardCount: shardCount,
	}
	if who != nil {
		request.SignedAtUnix = time.Now().Unix()
		sig, err := contributor.SignRequest(who.key, request)
		if err != nil {
			return protocol.Lease{}, nil, fmt.Errorf("worker: %w", err)
		}
		request.Signature = sig
	}
	var signed server.SignedLease
	if err := postJSON(ctx, client, serverURL+"/lease", request, &signed); err != nil {
		return protocol.Lease{}, nil, fmt.Errorf("worker: claim lease: %w", err)
	}
	return signed.Lease, signed.Signature, nil
}

func checkLease(lease protocol.Lease, signature []byte, serverPub ed25519.PublicKey, projectID, configHash, generator, function string) error {
	if lease.ProjectID != projectID || lease.ConfigHash != configHash || lease.Generator != generator {
		return errors.New("worker: lease identity mismatch")
	}
	if lease.Function != function {
		return fmt.Errorf("worker: lease is for function %q, not the requested %q", lease.Function, function)
	}
	if lease.ShardCount <= 0 || lease.ShardIndex < 0 || lease.ShardIndex >= lease.ShardCount {
		return errors.New("worker: invalid lease shard geometry")
	}
	if time.Now().Unix() >= lease.ExpiresAtUnix {
		return errors.New("worker: lease has expired")
	}
	payload, err := protocol.CanonicalJSON(lease)
	if err != nil {
		return fmt.Errorf("worker: canonicalise lease: %w", err)
	}
	if !ed25519.Verify(serverPub, payload, signature) {
		return errors.New("worker: lease signature is invalid")
	}
	return nil
}

func bestEntry(entries []entry) int {
	best := 0
	for i := 1; i < len(entries); i++ {
		x, y := entries[i], entries[best]
		if better(x, y) {
			best = i
		}
	}
	return best
}

func better(x, y entry) bool {
	xBody := x.candidate.Files[firstPath(x.candidate.Files)]
	yBody := y.candidate.Files[firstPath(y.candidate.Files)]
	if bh.Better(x.base, xBody, yBody) {
		return true
	}
	if bh.Better(y.base, yBody, xBody) {
		return false
	}
	return x.row.Key < y.row.Key
}

func firstPath(files map[string][]byte) string {
	first := ""
	for path := range files {
		if first == "" || path < first {
			first = path
		}
	}
	return first
}

func containsString(list []string, want string) bool {
	for _, value := range list {
		if value == want {
			return true
		}
	}
	return false
}

func normalizeServerURL(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("worker: server URL required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("worker: invalid server URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if host := u.Hostname(); !platform.IsLoopbackHost(host) && (!allowHTTP || !config.HTTPHostAllowed(host)) {
			return "", errors.New("worker: server URL must use https")
		}
	default:
		return "", fmt.Errorf("worker: unsupported server URL scheme %q", u.Scheme)
	}
	return strings.TrimRight(raw, "/"), nil
}

func getJSON(ctx context.Context, client *http.Client, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build GET %s: %w", endpoint, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("GET %s: status %d", endpoint, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return fmt.Errorf("decode GET %s: %w", endpoint, err)
	}
	return nil
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, in, out any) error {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(in); err != nil {
		return fmt.Errorf("encode POST %s: %w", endpoint, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return fmt.Errorf("build POST %s: %w", endpoint, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Error bodies are server-controlled; only the numeric status is safe.
		return fmt.Errorf("POST %s: status %d", endpoint, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return fmt.Errorf("decode POST %s: %w", endpoint, err)
	}
	return nil
}

// identity is the connected contributor a run signs as.
type identity struct {
	id  string
	key ed25519.PrivateKey
}

// contributorIdentity asks the coordinator whether the project requires contributor keys. When it does, it returns the
// identity the person connected with, or an error that says how to get one; nothing has been sent to /lease by then. When it
// does not, it returns nil and the run signs with the submission key. A key file inside the checkout is refused either way.
func contributorIdentity(ctx context.Context, client *http.Client, serverURL, projectID, configHash string, opts Options) (*identity, error) {
	var store *contributor.Store
	if opts.Contributors != nil {
		copied := *opts.Contributors
		if copied.ServerURL == "" {
			copied.ServerURL = serverURL
		}
		store = &copied
		if err := contributor.RefuseInside(store.KeyFile, opts.TreeDir); err != nil {
			return nil, fmt.Errorf("worker: %w", err)
		}
	}
	var directory json.RawMessage
	if err := getJSON(ctx, client, serverURL+"/projects", &directory); err != nil {
		return nil, fmt.Errorf("worker: read the project directory: %w", err)
	}
	required, err := contributor.RequiredFrom(directory, projectID, configHash)
	if err != nil {
		return nil, fmt.Errorf("worker: %w", err)
	}
	if !required {
		if strings.TrimSpace(opts.ContributorID) == "" {
			return nil, errors.New("worker: contributor id required")
		}
		if opts.Keys == nil {
			return nil, errors.New("worker: submission key source required")
		}
		return nil, nil
	}
	if store == nil {
		return nil, noIdentity(serverURL, projectID, nil)
	}
	id, key, err := store.Identity(projectID)
	if err != nil {
		return nil, noIdentity(serverURL, projectID, err)
	}
	return &identity{id: id, key: key}, nil
}

func noIdentity(serverURL, projectID string, cause error) error {
	msg := fmt.Sprintf("worker: project %q requires a connected contributor key: run: reddington-worker connect --server %s --project %s --label <name>, "+
		"then ask the server's operator to run reddington-server approve <code>", projectID, serverURL, projectID)
	if cause != nil && !errors.Is(cause, contributor.ErrNoIdentity) {
		return fmt.Errorf("%s (%w)", msg, cause)
	}
	return errors.New(msg)
}
