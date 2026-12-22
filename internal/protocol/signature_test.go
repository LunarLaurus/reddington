package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := testKeyPair(t)
	payload := CanonicalPayload(t)
	env, err := SignEnvelope(priv, payload)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	if len(env.Signature) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(env.Signature), ed25519.SignatureSize)
	}
	if !bytes.Equal(env.Payload, payload) {
		t.Fatalf("envelope payload = %q, want %q", env.Payload, payload)
	}
	got, err := VerifyEnvelope(pub, env)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("verified payload = %q, want %q", got, payload)
	}
}

func TestSignEnvelopeIsDeterministic(t *testing.T) {
	_, priv := testKeyPair(t)
	payload := CanonicalPayload(t)
	a, err := SignEnvelope(priv, payload)
	if err != nil {
		t.Fatalf("first SignEnvelope: %v", err)
	}
	b, err := SignEnvelope(priv, payload)
	if err != nil {
		t.Fatalf("second SignEnvelope: %v", err)
	}
	if !bytes.Equal(a.Signature, b.Signature) {
		t.Fatal("Ed25519 signatures must be deterministic for the same key and payload")
	}
}

func TestVerifyEnvelopeFailsClosed(t *testing.T) {
	pub, priv := testKeyPair(t)
	otherPub, _ := testKeyPair(t)
	payload := CanonicalPayload(t)
	good, err := SignEnvelope(priv, payload)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}

	tamperedPayload := SignedEnvelope{Payload: append([]byte(nil), good.Payload...), Signature: good.Signature}
	tamperedPayload.Payload[0] ^= 0x01
	tamperedSignature := SignedEnvelope{Payload: good.Payload, Signature: append([]byte(nil), good.Signature...)}
	tamperedSignature.Signature[0] ^= 0x01

	cases := []struct {
		name    string
		pub     ed25519.PublicKey
		env     SignedEnvelope
		wantErr string
	}{
		{"tampered payload", pub, tamperedPayload, "signature"},
		{"tampered signature", pub, tamperedSignature, "signature"},
		{"truncated signature", pub, SignedEnvelope{good.Payload, good.Signature[:len(good.Signature)-1]}, "signature"},
		{"extended signature", pub, SignedEnvelope{good.Payload, append(append([]byte(nil), good.Signature...), 0)}, "signature"},
		{"wrong public key", otherPub, good, "signature"},
		{"short public key", ed25519.PublicKey{1, 2, 3}, good, "public key"},
		{"nil public key", nil, good, "public key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyEnvelope(tc.pub, tc.env)
			if err == nil {
				t.Fatalf("VerifyEnvelope accepted %s; payload %q", tc.name, got)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestSignEnvelopeRejectsBadPrivateKey(t *testing.T) {
	for _, priv := range []ed25519.PrivateKey{nil, {1, 2, 3}} {
		if _, err := SignEnvelope(priv, CanonicalPayload(t)); err == nil {
			t.Fatal("SignEnvelope accepted a private key of the wrong size")
		}
	}
}

// CanonicalPayload returns canonical JSON bytes used by signature tests.
func CanonicalPayload(t *testing.T) []byte {
	t.Helper()
	b, err := CanonicalJSON(ResultRow{Name: "func_1234", Key: "deadbeef", Outcome: "match", Score: 100})
	if err != nil {
		t.Fatalf("CanonicalJSON fixture: %v", err)
	}
	return b
}
