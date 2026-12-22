package protocol

import (
	"crypto/ed25519"
	"errors"
	"fmt"
)

// signEnvelope signs the exact payload bytes with Ed25519. Callers pass bytes
// produced by CanonicalJSON so the signature covers a deterministic encoding.
func signEnvelope(priv ed25519.PrivateKey, payload []byte) (SignedEnvelope, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedEnvelope{}, fmt.Errorf("protocol: private key has %d bytes, want %d", len(priv), ed25519.PrivateKeySize)
	}
	return SignedEnvelope{
		Payload:   append([]byte(nil), payload...),
		Signature: ed25519.Sign(priv, payload),
	}, nil
}

// verifyEnvelope returns the signed payload only when the signature is valid.
// Every size error is checked explicitly: ed25519.Verify panics on a malformed
// public key or a signature of the wrong length, and a truncated signature is
// never treated as a partial match.
func verifyEnvelope(pub ed25519.PublicKey, env SignedEnvelope) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("protocol: public key has %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	if len(env.Signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("protocol: signature has %d bytes, want %d", len(env.Signature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, env.Payload, env.Signature) {
		return nil, errors.New("protocol: signature verification failed: payload or signature was tampered with")
	}
	return append([]byte(nil), env.Payload...), nil
}
