package releasesign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// strictBase64 is standard padded base64 that refuses non-zero padding bits, so each key or signature has one spelling.
var strictBase64 = base64.StdEncoding.Strict()

// KeyID names a public key: the lower-case hex SHA-256 of its 32 raw bytes, 64 characters. Release files, revocations and
// block lists name keys by it.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// isKeyID reports whether s is a well-formed key id (64 lower-case hex characters).
func isKeyID(s string) bool { return isLowerHex(s, sha256.Size*2) }

// isLowerHex reports whether s is exactly n lower-case hex characters.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// sameKeyID compares two key ids in constant time.
func sameKeyID(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// EncodePublicKey writes a public key as standard padded base64 (44 characters), the form key files and the built-in root
// key constant use.
func EncodePublicKey(pub ed25519.PublicKey) string { return strictBase64.EncodeToString(pub) }

// ParsePublicKey reads a public key written by EncodePublicKey. Surrounding white space is ignored; anything else that is
// not the exact encoding of 32 bytes is refused.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	text := strings.TrimSpace(s)
	if strings.HasPrefix(text, PrivateKeyPrefix) {
		return nil, errors.New("this is a private key file; give the public key file")
	}
	raw, err := strictBase64.DecodeString(text)
	if err != nil {
		return nil, errors.New("public key is not standard base64")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must decode to %d bytes", ed25519.PublicKeySize)
	}
	if !isStrongPublicKey(raw) {
		return nil, errors.New("public key is not a canonical curve point of large order")
	}
	return ed25519.PublicKey(raw), nil
}

// PrivateKeyPrefix starts every private key file, before the base64 seed. A public key file has no prefix, so neither
// file can be read as the other: a private key handed in where a public key belongs is refused, and can never be
// signed into a public statement.
const PrivateKeyPrefix = "reddington-private-key-v1:"

// GenerateKey makes a new key pair and returns the text of its private key file (PrivateKeyPrefix and the base64 seed).
// The seed is the only secret: it is written to a new file and never printed.
func GenerateKey() (string, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("generate key: %w", err)
	}
	return PrivateKeyPrefix + strictBase64.EncodeToString(priv.Seed()), pub, nil
}

// ParseSeed reads a private key file: PrivateKeyPrefix and the standard base64 of a 32-byte seed. Surrounding white space
// is ignored. The value never appears in an error.
func ParseSeed(s string) (ed25519.PrivateKey, error) {
	text := strings.TrimSpace(s)
	if !strings.HasPrefix(text, PrivateKeyPrefix) {
		return nil, errors.New("not a private key file: it lacks the prefix " + PrivateKeyPrefix + " at the start")
	}
	raw, err := strictBase64.DecodeString(strings.TrimPrefix(text, PrivateKeyPrefix))
	if err != nil {
		return nil, errors.New("private key file is not standard base64")
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("private key file must decode to a %d-byte seed", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// PublicOf returns the public half of a private key.
func PublicOf(priv ed25519.PrivateKey) (ed25519.PublicKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key has %d bytes, want %d", len(priv), ed25519.PrivateKeySize)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("private key has no Ed25519 public half")
	}
	return pub, nil
}

// EncodeSignature writes a detached signature file: standard padded base64 of the 64 signature bytes and a newline.
func EncodeSignature(sig []byte) []byte { return []byte(strictBase64.EncodeToString(sig) + "\n") }

// ParseSignature reads a detached signature file written by EncodeSignature. Surrounding white space is ignored.
func ParseSignature(data []byte) ([]byte, error) {
	text := strings.TrimSpace(string(data))
	if len(text) > strictBase64.EncodedLen(ed25519.SignatureSize) {
		return nil, refuse(ReasonBadSignature, "signature file is too long")
	}
	raw, err := strictBase64.DecodeString(text)
	if err != nil {
		return nil, refuse(ReasonBadSignature, "signature file is not standard base64")
	}
	if len(raw) != ed25519.SignatureSize {
		return nil, refuse(ReasonBadSignature, fmt.Sprintf("signature must decode to %d bytes", ed25519.SignatureSize))
	}
	return raw, nil
}

// verifySignature checks an Ed25519 signature. Every length is checked first: ed25519.Verify panics on a public key of
// the wrong size.
func verifySignature(pub ed25519.PublicKey, message, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, message, sig)
}
