package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"reddington/internal/platform"
)

// Signer is the local signing primitive. It is intentionally defined here
// rather than delegating to internal/protocol, whose signing stubs belong to a
// different leg; the parent can substitute a shared implementation later.
type Signer interface {
	Sign(payload []byte) ([]byte, error)
	Verify(payload, signature []byte) bool
	PublicKey() ed25519.PublicKey
}

type ed25519Signer struct {
	priv ed25519.PrivateKey
}

func (s *ed25519Signer) Sign(payload []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, payload), nil
}

func (s *ed25519Signer) Verify(payload, signature []byte) bool {
	return ed25519.Verify(s.PublicKey(), payload, signature)
}

func (s *ed25519Signer) PublicKey() ed25519.PublicKey {
	pub, ok := s.priv.Public().(ed25519.PublicKey)
	if !ok {
		// ed25519.PrivateKey.Public always returns an ed25519.PublicKey.
		return nil
	}
	return pub
}

// GenerateSigner creates an in-memory Ed25519 keypair. Tests use this so no
// real credential material is ever read from or written to disk.
func GenerateSigner() (Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return &ed25519Signer{priv: priv}, nil
}

// SignerFromSeed reconstructs a signer from a raw 32-byte Ed25519 seed.
func SignerFromSeed(seed []byte) (Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return &ed25519Signer{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// LoadOrCreateSigner loads the base64 seed at path, or generates one and
// persists it atomically with owner-only permissions when the file is absent.
func LoadOrCreateSigner(path string) (Signer, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the key path is the operator's configured path
	if err == nil {
		seed, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil {
			return nil, fmt.Errorf("decode signing seed %q: %w", path, decErr)
		}
		return SignerFromSeed(seed)
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read signing key %q: %w", path, err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(priv.Seed()))
	if err := platform.WriteFileAtomicOwnerOnly(path, encoded); err != nil {
		return nil, fmt.Errorf("persist signing key %q: %w", path, err)
	}
	return &ed25519Signer{priv: priv}, nil
}

// canonicalJSON normalises any JSON-marshalable value into compact JSON with
// recursively sorted object keys. Round-tripping through a decoder with
// UseNumber keeps integer literals exact and avoids map-ordering differences.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalised any
	if err := dec.Decode(&normalised); err != nil {
		return nil, err
	}
	return json.Marshal(normalised)
}
