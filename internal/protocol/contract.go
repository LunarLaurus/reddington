// Package protocol defines the signed wire contract between client and server.
// This file is parent-owned; implementation legs add behaviour in other files.
package protocol

import "crypto/ed25519"

// Manifest is the signed, publicly readable job description for one project generation.
type Manifest struct {
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	// HashVersion is the version of ConfigHash (see config.HashVersion). A manifest with none is version 1; the field is
	// omitted when zero so such a manifest keeps its bytes. The coordinator always sets it.
	HashVersion       int               `json:"hash_version,omitempty"`
	Repo              string            `json:"repo"`
	BaseCommit        string            `json:"base_commit"`
	CompilerID        string            `json:"compiler_id"`
	GeneratorVersions map[string]string `json:"generator_versions"`
	ShardCount        int               `json:"shard_count"`
	AssetManifestURL  string            `json:"asset_manifest_url"`
	ServerPublicKey   string            `json:"server_public_key"`
	// PRLabels are the labels the project's config declares for the pull requests of its landings. It is omitted when
	// empty, so the manifest of a project that declares none keeps its bytes.
	PRLabels []string `json:"pr_labels,omitempty"`
	// FunctionsSHA256, OpenSHA256 and SymbolsSHA256 are the SHA-256 of the function list, the open list and the symbol map at
	// BaseCommit, computed by the coordinator from its own clone. Each is omitted when the project names no such list, so a
	// manifest of a project without them keeps its bytes.
	FunctionsSHA256 string `json:"functions_sha256,omitempty"`
	OpenSHA256      string `json:"open_sha256,omitempty"`
	SymbolsSHA256   string `json:"symbols_sha256,omitempty"`
}

// Lease is a time-limited claim on one shard.
type Lease struct {
	ID         string `json:"id"`
	JobKey     string `json:"job_key"`
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	Generator  string `json:"generator"`
	// Function names the one function a lease is for, in projects whose unit of work is a
	// function. It is omitted when empty, so leases of other projects keep their bytes.
	Function      string `json:"function,omitempty"`
	ShardIndex    int    `json:"shard_index"`
	ShardCount    int    `json:"shard_count"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
}

// ResultRow is a compact outcome; file bodies never travel.
type ResultRow struct {
	Name          string `json:"name"`
	Key           string `json:"key"`
	Outcome       string `json:"outcome"`
	Cached        bool   `json:"cached"`
	Score         int    `json:"score"`
	Shape         string `json:"shape"`
	BuildError    bool   `json:"build_error"`
	Regression    bool   `json:"regression"`
	ElapsedMS     int64  `json:"elapsed_ms"`
	ToolchainHash string `json:"toolchain_hash"`
	CompilerID    string `json:"compiler_id"`
}

// Result is one idempotent submission, keyed by (job_key, row.key).
type Result struct {
	LeaseID    string `json:"lease_id"`
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	JobKey     string `json:"job_key"`
	// Function must equal the lease's function. Omitted when empty.
	Function      string      `json:"function,omitempty"`
	ContributorID string      `json:"contributor_id"`
	Rows          []ResultRow `json:"rows"`
}

// LedgerEvent is one JSONL line in the authoritative event log.
type LedgerEvent struct {
	TSUnix     int64  `json:"ts_unix"`
	Kind       string `json:"kind"`
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	// HashVersion is the version of ConfigHash. A row written before the field existed has none, and that means version 1
	// (see LedgerHashVersion); the field is omitted when zero so such a row keeps its bytes.
	HashVersion   int    `json:"hash_version,omitempty"`
	JobKey        string `json:"job_key"`
	Generator     string `json:"generator,omitempty"`
	ContributorID string `json:"contributor_id"`
	CompilerID    string `json:"compiler_id"`
	Detail        string `json:"detail"`
}

// SignedEnvelope carries canonical JSON bytes and an Ed25519 signature.
type SignedEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Implemented by the protocol leg.
func CanonicalJSON(v any) ([]byte, error) { return canonicalJSON(v) }

func SignEnvelope(priv ed25519.PrivateKey, payload []byte) (SignedEnvelope, error) {
	return signEnvelope(priv, payload)
}

func VerifyEnvelope(pub ed25519.PublicKey, env SignedEnvelope) ([]byte, error) {
	return verifyEnvelope(pub, env)
}

// LedgerHashVersion is the config hash version of a ledger event: the recorded one, or 1 for a row written before the
// version was recorded.
func LedgerHashVersion(ev LedgerEvent) int {
	if ev.HashVersion == 0 {
		return 1
	}
	return ev.HashVersion
}
