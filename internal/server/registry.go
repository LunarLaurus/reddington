package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"reddington/internal/config"
)

var (
	projectIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	hashPattern      = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	commitPattern    = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
)

// registrationKey namespaces every piece of state to one project generation.
type registrationKey struct {
	ProjectID  string
	ConfigHash string
}

// Registration is the validated registry entry for one project generation.
type Registration struct {
	ProjectID  string
	ConfigHash string
	// HashVersion is the version of ConfigHash. Only config.HashVersion is accepted.
	HashVersion int
	Repo        string
	BaseCommit  string
	CompilerID  string
	PublicKey   ed25519.PublicKey
	// VerifierKey is the optional key of the trusted verifier. Only it can confirm a claimed match (POST /verified).
	VerifierKey ed25519.PublicKey
	// RequireContributorKeys makes the project demand signed requests from connected contributors.
	RequireContributorKeys bool
	ShardCount             int
	GeneratorVersions      map[string]string
	AssetManifestURL       string
	// PRLabels are the labels the project's config declares for the pull requests of its landings, served in the manifest.
	PRLabels []string
	// FunctionsSHA256, OpenSHA256 and SymbolsSHA256 are the SHA-256 of the lists, served in the manifest when the coordinator
	// keeps no clone (with the clone the digests of the lists at the current base are served instead). New fills them from
	// the lists in the folder of config_path; a registration made in code gives its own. Empty means no such list.
	FunctionsSHA256, OpenSHA256, SymbolsSHA256 string
}

func (r Registration) key() registrationKey {
	return registrationKey{ProjectID: r.ProjectID, ConfigHash: r.ConfigHash}
}

// validHash reports whether s is a SHA-256 hex digest.
func validHash(s string) bool { return hashPattern.MatchString(s) }

// functionPattern is the shape of a function name in a lease: a short slug, as in the function list.
var functionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// validFunction reports whether s may name a function in a lease request.
func validFunction(s string) bool { return functionPattern.MatchString(s) }

// jobKeyFor is jobKey for a lease on one function. With no function it is exactly jobKey, so the
// keys of every ROM project are unchanged; with one, the function is part of the recipe.
func jobKeyFor(projectID, configHash, generator, function string, shardIndex, shardCount int) string {
	if function == "" {
		return jobKey(projectID, configHash, generator, shardIndex, shardCount)
	}
	recipe := strings.Join([]string{
		projectID, configHash, generator,
		fmt.Sprint(shardIndex), fmt.Sprint(shardCount), "function", function,
	}, "\x00")
	sum := sha256.Sum256([]byte(recipe))
	return hex.EncodeToString(sum[:])
}

// jobKey derives the deterministic identity of one shard of one generation.
func jobKey(projectID, configHash, generator string, shardIndex, shardCount int) string {
	recipe := strings.Join([]string{
		projectID, configHash, generator,
		fmt.Sprint(shardIndex), fmt.Sprint(shardCount),
	}, "\x00")
	sum := sha256.Sum256([]byte(recipe))
	return hex.EncodeToString(sum[:])
}

func validateRegistration(r Registration) error {
	if !projectIDPattern.MatchString(r.ProjectID) {
		return fmt.Errorf("invalid project id %q", r.ProjectID)
	}
	if !validHash(r.ConfigHash) {
		return fmt.Errorf("invalid config hash %q", r.ConfigHash)
	}
	if r.HashVersion != config.HashVersion {
		return fmt.Errorf("config hash version %d is not accepted: this server takes version %d only, so register the "+
			"project again with the config_hash that reddington-config-check prints and hash_version %d",
			r.HashVersion, config.HashVersion, config.HashVersion)
	}
	if !commitPattern.MatchString(r.BaseCommit) {
		return fmt.Errorf("invalid base commit %q", r.BaseCommit)
	}
	u, err := url.Parse(r.Repo)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid repo URL %q", r.Repo)
	}
	if len(r.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("public key must be %d bytes", ed25519.PublicKeySize)
	}
	return nil
}

func sameRegistration(a, b Registration) bool {
	return a.ProjectID == b.ProjectID &&
		a.ConfigHash == b.ConfigHash &&
		a.HashVersion == b.HashVersion &&
		a.Repo == b.Repo &&
		a.BaseCommit == b.BaseCommit &&
		a.CompilerID == b.CompilerID &&
		string(a.PublicKey) == string(b.PublicKey) &&
		string(a.VerifierKey) == string(b.VerifierKey) &&
		a.ShardCount == b.ShardCount &&
		a.AssetManifestURL == b.AssetManifestURL &&
		a.RequireContributorKeys == b.RequireContributorKeys &&
		slices.Equal(a.PRLabels, b.PRLabels) &&
		a.FunctionsSHA256 == b.FunctionsSHA256 && a.OpenSHA256 == b.OpenSHA256 && a.SymbolsSHA256 == b.SymbolsSHA256 &&
		equalStringMap(a.GeneratorVersions, b.GeneratorVersions)
}

func equalStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Register registers a project with default manifest metadata. Re-registering
// identical data is idempotent; changing any field is an error.
func (s *Server) Register(projectID, configHash, repo, baseCommit string, pub ed25519.PublicKey) error {
	return s.RegisterFull(Registration{
		ProjectID:         projectID,
		ConfigHash:        configHash,
		HashVersion:       config.HashVersion,
		Repo:              repo,
		BaseCommit:        baseCommit,
		PublicKey:         pub,
		ShardCount:        DefaultShardCount,
		GeneratorVersions: map[string]string{},
	})
}

// RegisterFull registers a project with explicit manifest metadata.
func (s *Server) RegisterFull(r Registration) error {
	if err := validateRegistration(r); err != nil {
		return err
	}
	if r.GeneratorVersions == nil {
		r.GeneratorVersions = map[string]string{}
	}
	if r.ShardCount <= 0 {
		r.ShardCount = DefaultShardCount
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.registrations[r.key()]; ok {
		if !sameRegistration(existing, r) {
			return fmt.Errorf("conflicting registration for %s/%s", r.ProjectID, r.ConfigHash)
		}
		return nil
	}
	s.registrations[r.key()] = r
	s.appendEventLocked("register", r, "", "", "", "")
	return s.persistLocked()
}
