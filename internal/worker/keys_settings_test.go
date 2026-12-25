package worker

import (
	"encoding/base64"
	"path/filepath"
	"testing"

	"reddington/internal/platform"
	"reddington/internal/settings"
)

func TestSubmissionKeyEnvIsTheDeclaredSetting(t *testing.T) {
	if SubmissionKeyEnv != settings.WorkerSubmissionKey.Env {
		t.Fatalf("%s differs from the declared setting %s", SubmissionKeyEnv, settings.WorkerSubmissionKey.Env)
	}
}

func TestConfiguredKeySourceUsesTheKeyringOnlyWhenGiven(t *testing.T) {
	seed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	ring := platform.NewFakeKeyring()
	if err := ring.Set(KeyringService, KeyringUser("p"), seed); err != nil {
		t.Fatal(err)
	}
	none := func(string) string { return "" }
	if _, err := ConfiguredKeySource(none, "", nil).Load("p"); err == nil {
		t.Fatal("with no keyring given, no keyring may be consulted")
	}
	if _, err := ConfiguredKeySource(none, "", ring).Load("p"); err != nil {
		t.Fatalf("a keyring that was given must be used: %v", err)
	}
	env := func(name string) string {
		if name == SubmissionKeyEnv {
			return seed
		}
		return ""
	}
	if _, err := ConfiguredKeySource(env, "", nil).Load("p"); err != nil {
		t.Fatalf("the variable must work without a keyring: %v", err)
	}
}

func TestConfiguredKeySourceReadsAModeSixHundredFile(t *testing.T) {
	seed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	path := filepath.Join(t.TempDir(), "submission.key")
	if err := platform.WriteFileAtomicOwnerOnly(path, []byte(seed+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfiguredKeySource(func(string) string { return "" }, path, nil).Load("p"); err != nil {
		t.Fatalf("the key file must work without a keyring: %v", err)
	}
}
