package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

// testKey derives a fixed key pair from one repeated byte, so failures are reproducible.
func testKey(b byte) (ed25519.PrivateKey, ed25519.PublicKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		panic("no public key")
	}
	return priv, pub
}

var (
	rootPriv, rootPub       = testKey(1)
	releasePriv, releasePub = testKey(2)
	otherPriv, otherPub     = testKey(3)
)

// hex64 is a 64-character lower-case hex string of one repeated digit.
func hex64(c string) string { return strings.Repeat(c, 64) }

// baseRelease is a valid stable release one step above baseState.
func baseRelease() Release {
	return Release{
		Channel: ChannelStable,
		Clients: []ClientZip{
			{Name: "reddington-linux-amd64.zip", SHA256: hex64("a")},
			{Name: "reddington-windows-amd64.zip", SHA256: hex64("b")},
		},
		KeyID:       KeyID(releasePub),
		Sequence:    10,
		ServerImage: "sha256:" + hex64("c"),
		Type:        TypeRelease,
		Version:     "0.73.0",
	}
}

// baseState is a client on 0.72.0 that trusts releasePub and has applied root statements up to 3.
func baseState() State {
	return State{
		RootKey:         append(ed25519.PublicKey(nil), rootPub...),
		RootSequence:    3,
		ReleaseKey:      append(ed25519.PublicKey(nil), releasePub...),
		Installed:       Version{Major: 0, Minor: 72, Patch: 0},
		ReleaseSequence: 9,
	}
}

// signRaw encodes v with the canonical encoder, skipping every validity check, and signs it with priv. Tests use it to
// build documents the package itself would refuse to sign.
func signRaw(t *testing.T, priv ed25519.PrivateKey, v any) (data, sig []byte) {
	t.Helper()
	data, err := protocol.CanonicalJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	return data, ed25519.Sign(priv, data)
}

// mustSignRelease signs r with priv through the package.
func mustSignRelease(t *testing.T, priv ed25519.PrivateKey, r Release) (data, sig []byte) {
	t.Helper()
	data, sig, err := SignRelease(priv, r)
	if err != nil {
		t.Fatalf("sign release: %v", err)
	}
	return data, sig
}

// mustSignStatement signs s with priv through the package.
func mustSignStatement(t *testing.T, priv ed25519.PrivateKey, s Statement) (data, sig []byte) {
	t.Helper()
	data, sig, err := SignStatement(priv, s)
	if err != nil {
		t.Fatalf("sign statement: %v", err)
	}
	return data, sig
}

// mustSign signs data with priv directly.
func mustSign(priv ed25519.PrivateKey, data []byte) []byte { return ed25519.Sign(priv, data) }

// hexSum is the lower-case hex SHA-256 of b.
func hexSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// wantReason fails unless err is a refusal for want.
func wantReason(t *testing.T, err error, want Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want refusal %q", want)
	}
	if got := ReasonOf(err); got != want {
		t.Fatalf("refused with %q (%v), want %q", got, err, want)
	}
	var refusal *Refusal
	if !strings.Contains(err.Error(), string(want)) || !errors.As(err, &refusal) || !errors.Is(err, want) {
		t.Fatalf("error %q is not a *Refusal naming %q", err, want)
	}
}
