package worker

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"reddington/internal/platform"
)

func TestParseSeedRejectsMalformedWithoutEchoingIt(t *testing.T) {
	for _, seed := range []string{
		"not base64 at all",
		base64.StdEncoding.EncodeToString([]byte("short")),
		"",
	} {
		_, err := ParseSeed(seed)
		if err == nil {
			t.Fatalf("ParseSeed(%q) succeeded", seed)
		}
		if strings.Contains(err.Error(), seed) && seed != "" {
			t.Fatalf("error %q echoes the supplied key", err)
		}
	}
}

func TestGenerateSeedRoundTrip(t *testing.T) {
	seed, pub, err := GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.PublicKey(key.Public().(ed25519.PublicKey)).Equal(pub) {
		t.Fatal("parsed key does not match generated public key")
	}
}

func TestKeySourcesResolveRuntimeKey(t *testing.T) {
	const project = "body-harvest"
	seed, pub, err := GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	ring := platform.NewFakeKeyring()
	if err := ring.Set(KeyringService, KeyringUser(project), seed); err != nil {
		t.Fatal(err)
	}

	fromRing, err := KeyringKey{Keyring: ring}.Load(project)
	if err != nil {
		t.Fatalf("keyring load: %v", err)
	}
	if !fromRing.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("keyring key differs from the stored seed")
	}

	fromEnv, err := EnvKey{Lookup: func(string) string { return seed }}.Load(project)
	if err != nil {
		t.Fatalf("env load: %v", err)
	}
	if !fromEnv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("env key differs from the stored seed")
	}

	fromExplicit, err := ExplicitKey{Seed: seed}.Load(project)
	if err != nil {
		t.Fatalf("explicit load: %v", err)
	}
	if !fromExplicit.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("explicit key differs from the stored seed")
	}

	missing, err := KeyringKey{Keyring: ring}.Load("other-project")
	if err == nil || missing != nil {
		t.Fatalf("missing keyring entry = %v, %v; want error", missing, err)
	}
	if strings.Contains(err.Error(), seed) {
		t.Fatalf("missing-key error leaked the seed: %v", err)
	}
}

func TestChainFallsBackToKeyring(t *testing.T) {
	const project = "demo-project"
	seed, pub, err := GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	ring := platform.NewFakeKeyring()
	if err := ring.Set(KeyringService, KeyringUser(project), seed); err != nil {
		t.Fatal(err)
	}
	source := DefaultKeySource(func(string) string { return "" }, ring)
	key, err := source.Load(project)
	if err != nil {
		t.Fatalf("chain load: %v", err)
	}
	if !key.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("chain returned the wrong key")
	}
	if _, err := source.Load("unregistered-project"); err == nil {
		t.Fatal("chain accepted a project with no key source")
	}
}

// With no key anywhere, the error names every way to supply one, the keyring opt-in included: a setup that used to fall
// back to the OS keyring on its own learns what changed.
func TestNoSubmissionKeyNamesEverySource(t *testing.T) {
	_, err := ConfiguredKeySource(func(string) string { return "" }, "", nil).Load("p")
	if err == nil {
		t.Fatal("a key source with no key loaded one")
	}
	for _, want := range []string{"--submission-key", "REDDINGTON_SUBMISSION_KEY", "--submission-key-file", "--use-keyring"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}
