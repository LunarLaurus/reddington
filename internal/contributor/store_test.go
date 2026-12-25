package contributor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/platform"
)

func TestTheFileBackendKeepsTheKeyAndTheIDAndMakesAPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "contributor.key")
	s := Store{KeyFile: path, ServerURL: "https://c.example"}
	key, err := s.LoadOrCreate("ww")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Load("ww"); ok {
		t.Fatal("an identity without an id counted as connected")
	}
	if err := s.SaveID("ww", "ww-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	id, got, ok := s.Load("ww")
	if !ok || id != "ww-0123456789abcdef" || !bytes.Equal(got, key) {
		t.Fatalf("Load = %q %v", id, ok)
	}
	again, err := s.LoadOrCreate("ww")
	if err != nil || !bytes.Equal(again, key) {
		t.Fatalf("a second LoadOrCreate made a new key: %v", err)
	}
	// Owner-only on every OS, also after SaveID replaced the file: mode 0600, or on Windows a protected DACL for the
	// current user alone.
	if err := platform.CheckOwnerOnly(path); err != nil {
		t.Fatalf("the key file is not owner-only: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, %v", info.Mode().Perm(), err)
		}
	}
}

// A key file that others can open is refused on every OS: on Linux and macOS a group or other permission bit, on Windows
// a DACL that is not owner-only (here, a file rewritten with os.WriteFile, which inherits its folder's ACL).
func TestAKeyFileOthersCanReadIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contributor.key")
	s := Store{KeyFile: path, ServerURL: "https://c.example"}
	if _, err := s.LoadOrCreate("ww"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveID("ww", "ww-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a test path
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o640); err != nil { //nolint:gosec // G306: the loose file is the point
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := platform.CheckOwnerOnly(path); err == nil {
		t.Fatal("the rewritten control file is owner-only: the test would compare nothing")
	}
	_, _, err = s.Identity("ww")
	if !errors.Is(err, ErrKeyFileTooOpen) {
		t.Fatalf("err = %v, want ErrKeyFileTooOpen", err)
	}
	if _, _, ok := s.Load("ww"); ok {
		t.Fatal("Load used a key file that others can read")
	}
	if _, err := s.LoadOrCreate("ww"); !errors.Is(err, ErrKeyFileTooOpen) {
		t.Fatalf("LoadOrCreate rewrote or reused an open file: %v", err)
	}
}

func TestTheKeyFileBelongsToOneServerAndProject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contributor.key")
	a := Store{KeyFile: path, ServerURL: "https://a.example"}
	if _, err := a.LoadOrCreate("ww"); err != nil {
		t.Fatal(err)
	}
	if err := a.SaveID("ww", "ww-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]Store{
		"another server":  {KeyFile: path, ServerURL: "https://b.example"},
		"another project": {KeyFile: path, ServerURL: "https://a.example"},
	} {
		project := "ww"
		if name == "another project" {
			project = "other"
		}
		if _, _, ok := s.Load(project); ok {
			t.Errorf("%s: the identity leaked", name)
		}
		if _, err := s.LoadOrCreate(project); err == nil {
			t.Errorf("%s: LoadOrCreate overwrote a key that belongs elsewhere", name)
		}
	}
	// A trailing slash and case in the host are the same server.
	if _, _, ok := (Store{KeyFile: path, ServerURL: "https://A.example/"}).Load("ww"); !ok {
		t.Error("a trailing slash made another server")
	}
}

func TestNoErrorHoldsTheSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contributor.key")
	s := Store{KeyFile: path, ServerURL: "https://c.example"}
	key, err := s.LoadOrCreate("ww")
	if err != nil {
		t.Fatal(err)
	}
	seed := base64.StdEncoding.EncodeToString(key.Seed())
	raw, _ := os.ReadFile(path)
	// Damage the file in several ways; no error may repeat any part of the seed.
	for name, damaged := range map[string][]byte{
		"truncated":  raw[:len(raw)/2],
		"wrong json": bytes.Replace(raw, []byte(`"seed"`), []byte(`"seed":1,"x"`), 1),
		"bad seed":   bytes.Replace(raw, []byte(seed[:8]), []byte("!!!!!!!!"), 1),
	} {
		if err := os.WriteFile(path, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, ierr := s.Identity("ww")
		_, cerr := s.LoadOrCreate("ww")
		for _, e := range []error{ierr, cerr} {
			if e != nil && (strings.Contains(e.Error(), seed) || strings.Contains(e.Error(), seed[8:24])) {
				t.Errorf("%s: an error holds the seed: %v", name, e)
			}
		}
	}
}

func TestTheKeyFileMayNotLieInsideATree(t *testing.T) {
	tree := t.TempDir()
	cases := map[string]bool{
		filepath.Join(tree, "contributor.key"):                          true,
		filepath.Join(tree, "a", "b", "contributor.key"):                true,
		filepath.Join(tree, ".reddington", "contributor.key"):           true,
		filepath.Join(filepath.Dir(tree), "outside.key"):                false,
		filepath.Join(filepath.Dir(tree), filepath.Base(tree)+"2", "k"): false, // a sibling with the same prefix
	}
	for path, inside := range cases {
		err := RefuseInside(path, tree)
		if inside && err == nil {
			t.Errorf("%s: accepted inside the tree", path)
		}
		if !inside && err != nil {
			t.Errorf("%s: refused: %v", path, err)
		}
	}
	// A relative path is judged by where it points.
	t.Chdir(tree)
	if err := RefuseInside("contributor.key", tree); err == nil {
		t.Error("a relative path into the tree was accepted")
	}
	if err := RefuseInside("", tree); err != nil {
		t.Errorf("no key file is not a violation: %v", err)
	}
}

func TestTheKeyringBackendStillWorksAndIsKeptApart(t *testing.T) {
	ring := platform.NewFakeKeyring()
	a := Store{Keyring: ring, ServerURL: "https://a.example"}
	k, err := a.LoadOrCreate("ww")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SaveID("ww", "ww-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if id, got, ok := a.Load("ww"); !ok || id == "" || !ed25519.PublicKey(got.Public().(ed25519.PublicKey)).Equal(k.Public()) {
		t.Fatal("keyring identity lost")
	}
	if _, _, ok := (Store{Keyring: ring, ServerURL: "https://b.example"}).Load("ww"); ok {
		t.Fatal("another server's identity leaked")
	}
}

// failingRing is a keyring whose Get fails the way a locked or unreachable keyring does, and that counts writes.
type failingRing struct {
	inner  *platform.FakeKeyring
	getErr error
	sets   int
}

func (f *failingRing) Get(service, user string) (string, error) {
	if f.getErr != nil {
		return "", f.getErr
	}
	return f.inner.Get(service, user)
}

func (f *failingRing) Set(service, user, secret string) error {
	f.sets++
	return f.inner.Set(service, user, secret)
}

func (f *failingRing) Delete(service, user string) error { return f.inner.Delete(service, user) }

func TestALockedKeyringNeverCostsAnApprovedIdentity(t *testing.T) {
	ring := &failingRing{inner: platform.NewFakeKeyring()}
	s := Store{Keyring: ring, ServerURL: "https://c.example"}
	key, err := s.LoadOrCreate("ww")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveID("ww", "ww-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	before := ring.sets
	// The keyring is now locked: Get fails for a reason that is not "no such entry".
	ring.getErr = errors.New("the keyring is locked")
	if _, err := s.LoadOrCreate("ww"); err == nil || !strings.Contains(err.Error(), "keyring") {
		t.Fatalf("LoadOrCreate on a locked keyring: %v, want the keyring failure", err)
	}
	if ring.sets != before {
		t.Fatalf("the locked keyring was written to %d more time(s): an approved identity would have been overwritten", ring.sets-before)
	}
	if err := s.SaveID("ww", "ww-other"); err == nil {
		t.Fatal("SaveID wrote through a keyring that could not be read")
	}
	if _, _, err := s.Identity("ww"); err == nil || errors.Is(err, ErrNoIdentity) {
		t.Fatalf("Identity = %v: a locked keyring is not 'no identity'", err)
	}
	// Unlocked again, the same identity is still there.
	ring.getErr = nil
	if id, got, ok := s.Load("ww"); !ok || id != "ww-0123456789abcdef" || !bytes.Equal(got, key) {
		t.Fatal("the identity was lost")
	}
}

func TestAMissingKeyringEntryIsStillJustMissing(t *testing.T) {
	ring := &failingRing{inner: platform.NewFakeKeyring()}
	s := Store{Keyring: ring, ServerURL: "https://c.example"}
	if _, _, err := s.Identity("ww"); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("Identity on an empty keyring = %v, want ErrNoIdentity", err)
	}
	if _, err := s.LoadOrCreate("ww"); err != nil || ring.sets != 1 {
		t.Fatalf("a first LoadOrCreate must create the key: %v, %d writes", err, ring.sets)
	}
}

func TestAnUnreadableKeyFileSaysWhoShouldOwnIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file ownership by user is a POSIX matter; Windows has no such failure here")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	path := filepath.Join(t.TempDir(), "contributor.key")
	s := Store{KeyFile: path, ServerURL: "https://c.example"}
	if _, err := s.LoadOrCreate("ww"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(path, 0o600) }()
	_, _, err := s.Identity("ww")
	if err == nil || !strings.Contains(err.Error(), "owned by the user") {
		t.Fatalf("err = %v, want a message that asks whether the file is owned by the user the process runs as", err)
	}
}

func TestAPermissionFailureOnTheKeyFileAsksAboutItsOwner(t *testing.T) {
	// Independent of the platform and of who runs the test: the mapping from a permission error to the message.
	err := unreadable(&os.PathError{Op: "open", Path: "/data/contributor.key", Err: os.ErrPermission})
	if !strings.Contains(err.Error(), "owned by the user this process runs as") || strings.Contains(err.Error(), "/data") {
		t.Fatalf("err = %v", err)
	}
	if other := unreadable(errors.New("input/output error")); strings.Contains(other.Error(), "owned by") {
		t.Fatalf("an unrelated failure got the ownership hint: %v", other)
	}
}
