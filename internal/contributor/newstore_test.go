package contributor

import (
	"os"
	"strings"
	"testing"

	"reddington/internal/platform"
)

// isolate points the user's config directory at a temporary one, on every platform.
func isolate(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
}

func TestNewStoreUsesADefaultFileWithoutAKeyring(t *testing.T) {
	isolate(t)
	st := NewStore("", nil, "https://a.example")
	if st.Keyring != nil || st.KeyFile == "" {
		t.Fatalf("with no key file and no keyring a default file is used: %+v", st)
	}
	other := NewStore("", nil, "https://b.example")
	if other.KeyFile == st.KeyFile {
		t.Fatal("two servers must not share one default file")
	}
	key, err := st.LoadOrCreate("p")
	if err != nil || len(key) == 0 {
		t.Fatalf("connect must be able to write a key without a keyring: %v", err)
	}
	if _, err := os.Stat(st.KeyFile); err != nil {
		t.Fatalf("the key must be in the default file: %v", err)
	}
	if strings.Contains(st.KeyFile, "..") {
		t.Fatalf("path %q", st.KeyFile)
	}
}

func TestNewStorePrefersTheNamedFileThenTheGivenKeyring(t *testing.T) {
	isolate(t)
	if st := NewStore("/k/file.key", platform.NewFakeKeyring(), "https://a.example"); st.KeyFile != "/k/file.key" || st.Keyring != nil {
		t.Fatalf("a named file wins: %+v", st)
	}
	ring := platform.NewFakeKeyring()
	if st := NewStore("", ring, "https://a.example"); st.Keyring != ring || st.KeyFile != "" {
		t.Fatalf("a keyring that was opted in to is used: %+v", st)
	}
}
