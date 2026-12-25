package server

import "reddington/internal/protocol"

// LeaseRequest claims a deterministic shard for one registered generation.
type LeaseRequest struct {
	Project   string `json:"project"`
	Hash      string `json:"hash"`
	Generator string `json:"generator"`
	// Function asks for a lease on one function of an x86-style project. Omitted for ROM projects.
	Function      string `json:"function,omitempty"`
	ContributorID string `json:"contributor_id"`
	ShardCount    int    `json:"shard_count,omitempty"`
	// SignedAtUnix and Signature are required when the project demands contributor keys: the signature is the contributor's
	// Ed25519 signature over the canonical JSON of this request with Signature left empty.
	SignedAtUnix int64  `json:"signed_at_unix,omitempty"`
	Signature    []byte `json:"signature,omitempty"`
}

// SignedLease is a lease together with the server's signature over the
// canonical JSON of the lease. The client echoes both when renewing or
// submitting results, so the server can detect tampering.
type SignedLease struct {
	Lease     protocol.Lease `json:"lease"`
	Signature []byte         `json:"signature"`
}

// RenewRequest extends a live lease.
type RenewRequest struct {
	Lease     protocol.Lease `json:"lease"`
	Signature []byte         `json:"signature"`
}

// ResultRequest submits compact result rows under a signed lease. Signature is
// made by the project's registered public key over the canonical Result.
type ResultRequest struct {
	Lease          protocol.Lease  `json:"lease"`
	LeaseSignature []byte          `json:"lease_signature"`
	Result         protocol.Result `json:"result"`
	Signature      []byte          `json:"signature"`
}

// ResultResponse reports how many rows were accepted (all or nothing).
type ResultResponse struct {
	Accepted  int  `json:"accepted"`
	Duplicate bool `json:"duplicate,omitempty"`
}

// PublicProject is the harmless directory entry returned by /projects. It
// contains only data that already lives in the public decomp repo config.
type PublicProject struct {
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	// HashVersion is the version of ConfigHash.
	HashVersion int    `json:"hash_version"`
	Repo        string `json:"repo"`
	BaseCommit  string `json:"base_commit"`
	// RequireContributorKeys tells an agent that this project wants signed requests from a connected contributor.
	RequireContributorKeys bool `json:"require_contributor_keys,omitempty"`
}

// ProjectMetrics is a public aggregate for one registered generation. It holds
// counts only: no paths, tokens, contributor identities or result details.
type ProjectMetrics struct {
	ProjectID    string `json:"project_id"`
	ConfigHash   string `json:"config_hash"`
	JobsLeased   int    `json:"jobs_leased"`
	RowsAccepted int    `json:"rows_accepted"`
	Matches      int    `json:"matches"`
	BuildErrors  int    `json:"build_errors"`
}

// Metrics is the signed public feed derived from the ledger.
type Metrics struct {
	Projects        []ProjectMetrics `json:"projects"`
	TotalRows       int              `json:"total_rows"`
	GeneratedAtUnix int64            `json:"generated_at_unix"`
}

type errorBody struct {
	Error string `json:"error"`
}
