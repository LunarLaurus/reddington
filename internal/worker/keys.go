package worker

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"reddington/internal/platform"
)

const (
	// KeyringService and KeyringUser build the OS keyring slot holding the
	// project's Ed25519 submission seed. The seed is never written to a config
	// file, a state file, a log, a result row or an error message.
	KeyringService = "reddington"

	// SubmissionKeyEnv is the explicit test/local escape hatch. It is read at
	// runtime, never persisted, and never printed.
	SubmissionKeyEnv = "REDDINGTON_SUBMISSION_KEY"
)

// KeyringUser scopes one submission key to one registered project generation.
func KeyringUser(projectID string) string {
	return "submission-key:" + projectID
}

// KeySource resolves a project submission key at runtime.
type KeySource interface {
	Load(projectID string) (ed25519.PrivateKey, error)
}

// ExplicitKey is a runtime-supplied base64 Ed25519 seed. It exists for tests
// and for operators who deliberately pass a key on the command line; the value
// is held only in memory.
type ExplicitKey struct {
	Seed string
}

func (k ExplicitKey) Load(string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(k.Seed) == "" {
		return nil, errors.New("worker: no submission key supplied")
	}
	return ParseSeed(k.Seed)
}

// EnvKey reads the submission seed from the environment at runtime.
type EnvKey struct {
	Lookup func(string) string
}

func (k EnvKey) Load(projectID string) (ed25519.PrivateKey, error) {
	lookup := k.Lookup
	if lookup == nil {
		lookup = os.Getenv
	}
	return ExplicitKey{Seed: lookup(SubmissionKeyEnv)}.Load(projectID)
}

// KeyringKey reads the submission seed from an OS keyring. Tests inject
// platform.FakeKeyring; production uses platform.OSKeyring.
type KeyringKey struct {
	Keyring platform.Keyring
}

func (k KeyringKey) Load(projectID string) (ed25519.PrivateKey, error) {
	if k.Keyring == nil {
		return nil, errors.New("worker: no keyring")
	}
	if strings.TrimSpace(projectID) == "" {
		return nil, errors.New("worker: project id required for keyring lookup")
	}
	secret, err := k.Keyring.Get(KeyringService, KeyringUser(projectID))
	if err != nil {
		// Keyring errors are deliberately discarded: they may echo the stored
		// value, and a missing key must never surface as a credential leak.
		return nil, fmt.Errorf("worker: submission key unavailable in OS keyring for project %q", projectID)
	}
	return ParseSeed(secret)
}

type chainKey struct {
	sources []KeySource
}

// Chain tries each source in order. It reports only a generic failure so a
// rejected source can never leak secret material through an error.
func Chain(sources ...KeySource) KeySource {
	copyOf := append([]KeySource(nil), sources...)
	return chainKey{sources: copyOf}
}

func (c chainKey) Load(projectID string) (ed25519.PrivateKey, error) {
	for _, source := range c.sources {
		if source == nil {
			continue
		}
		if key, err := source.Load(projectID); err == nil {
			return key, nil
		}
	}
	return nil, errors.New("worker: no submission key: give --submission-key, REDDINGTON_SUBMISSION_KEY or " +
		"--submission-key-file, or opt in to the OS keyring with --use-keyring")
}

// DefaultKeySource prefers an explicit runtime seed (flag or environment) and falls back to the keyring only when one is
// given: a nil keyring means the operator did not opt in. Nothing here writes secrets anywhere.
func DefaultKeySource(lookup func(string) string, keyring platform.Keyring) KeySource {
	return ConfiguredKeySource(lookup, "", keyring)
}

// ConfiguredKeySource tries the environment, then the named mode 600 file, then the keyring. A nil keyring means the
// operator did not opt in to the OS keyring, and it is never consulted.
func ConfiguredKeySource(lookup func(string) string, keyFile string, keyring platform.Keyring) KeySource {
	sources := []KeySource{EnvKey{Lookup: lookup}}
	if keyFile != "" {
		sources = append(sources, KeyringKey{Keyring: platform.FileKeyring{Path: keyFile}})
	}
	if keyring != nil {
		sources = append(sources, KeyringKey{Keyring: keyring})
	}
	return Chain(sources...)
}

// ParseSeed decodes a padded or unpadded base64 Ed25519 seed. The supplied
// value is never included in an error, so a malformed key cannot be logged.
func ParseSeed(encoded string) (ed25519.PrivateKey, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("worker: empty submission key")
	}
	seed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		seed, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, errors.New("worker: submission key is not valid base64")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("worker: submission key must decode to %d bytes", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// GenerateSeed creates a new submission key pair. The returned seed is the
// only secret; callers put it in an OS keyring or pass it explicitly at
// runtime, and register the public key with the project server.
func GenerateSeed() (string, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("worker: generate submission key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), pub, nil
}
