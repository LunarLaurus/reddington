package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/releasesign"
)

// writeFile writes a file of the test and returns its path.
func writeFile(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func sha(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// A tools release is signed from a draft and verified with the keys, and each binary is checked against it. The keys here are
// throwaway ones the test makes; no real key is read.
func TestSignAndVerifyAToolsRelease(t *testing.T) {
	dir := t.TempDir()
	releasePriv, releasePub, _ := keygen(t, dir, "release")
	_, rootPub, _ := keygen(t, dir, "root")
	linux := writeFile(t, dir, "reddington-tools-v0.88.0-linux-amd64", "linux binary")
	mac := writeFile(t, dir, "reddington-tools-v0.88.0-darwin-arm64", "mac binary")
	draft := writeFile(t, dir, "draft.json", `{"version":"0.88.0","files":[`+
		`{"name":"reddington-tools-v0.88.0-linux-amd64","sha256":"`+sha("linux binary")+`"},`+
		`{"name":"reddington-tools-v0.88.0-darwin-arm64","sha256":"`+sha("mac binary")+`"}]}`)
	out := filepath.Join(dir, "tools-release.json")

	code, stdout, stderr := runCmd("sign", "--key", releasePriv, "--draft", draft, "--out", out)
	if code != 0 || !strings.Contains(stdout, "tools release: ") || !strings.Contains(stdout, "files: 2") {
		t.Fatalf("sign: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	data, err := os.ReadFile(out) //nolint:gosec // G304: a file the test wrote
	if err != nil || !strings.HasPrefix(string(data), `{"files":[{"name":"reddington-tools-v0.88.0-darwin-arm64"`) {
		t.Fatalf("release file: %q, %v", data, err)
	}

	verify := func(extra ...string) (int, string, string) {
		args := append([]string{"verify", "--file", out, "--root-key", rootPub, "--release-key", releasePub}, extra...)
		return runCmd(args...)
	}
	code, stdout, stderr = verify("--binary", linux, "--binary", mac)
	if code != 0 || !strings.Contains(stdout, "accepted: tools release 0.88.0, 2 files") || !strings.Contains(stdout, "file ok: reddington-tools-v0.88.0-linux-amd64") ||
		!strings.Contains(stdout, "file ok: reddington-tools-v0.88.0-darwin-arm64") {
		t.Fatalf("verify: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// A swapped binary, an unlisted file, a wrong key and a missing key are all refused, and "accepted" is not printed.
	writeFile(t, dir, "reddington-tools-v0.88.0-linux-amd64", "tampered")
	if code, stdout, stderr := verify("--binary", linux); code != 1 || strings.Contains(stdout, "accepted") || !strings.Contains(stderr, "file-digest-mismatch") {
		t.Fatalf("tampered: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	other := writeFile(t, dir, "other-binary", "x")
	if code, _, stderr := verify("--binary", other); code != 1 || !strings.Contains(stderr, "file-not-listed") {
		t.Fatalf("unlisted: exit %d, stderr %q", code, stderr)
	}
	_, otherPub, _ := keygen(t, dir, "other")
	if code, _, stderr := runCmd("verify", "--file", out, "--root-key", rootPub, "--release-key", otherPub); code != 1 || !strings.Contains(stderr, "key-not-current") {
		t.Fatalf("another key: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runCmd("verify", "--file", out, "--root-key", rootPub); code != 2 || !strings.Contains(stderr, "--release-key is required") {
		t.Fatalf("no release key: exit %d, stderr %q", code, stderr)
	}
	// A client release's flags still work: the zip list is for client releases only, and a tools file is not a zip.
	if code, _, _ := verify("--zip", linux); code != 0 {
		t.Fatalf("--zip is ignored for a tools release: exit %d", code)
	}
}

// The release key alone is enough for a tools release, the root key joins later; a client release and a root-signed statement
// still need the root key.
func TestAToolsReleaseIsVerifiedWithTheReleaseKeyAlone(t *testing.T) {
	dir := t.TempDir()
	priv, pub, _ := keygen(t, dir, "release")
	bin := writeFile(t, dir, "reddington-tools-v0.88.0-linux-amd64", "linux binary")
	draft := writeFile(t, dir, "draft.json", `{"version":"0.88.0","files":[{"name":"reddington-tools-v0.88.0-linux-amd64","sha256":"`+sha("linux binary")+`"}]}`)
	out := filepath.Join(dir, "tools.json")
	if code, _, stderr := runCmd("sign", "--key", priv, "--draft", draft, "--out", out); code != 0 {
		t.Fatalf("sign: %d %s", code, stderr)
	}
	code, stdout, stderr := runCmd("verify", "--file", out, "--release-key", pub, "--binary", bin)
	if code != 0 || !strings.Contains(stdout, "accepted: tools release 0.88.0, 1 files") || !strings.Contains(stdout, "file ok: reddington-tools-v0.88.0-linux-amd64") {
		t.Fatalf("release key alone: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if code, stdout, _ := runCmd("verify", "--file", out, "--binary", bin); code != 2 || strings.Contains(stdout, "accepted") {
		t.Fatalf("no key at all: exit %d, stdout %q", code, stdout)
	}

	// A client release without a root key is refused before anything is accepted.
	clientDraft := writeFile(t, dir, "client.json", `{"version":"0.88.0","sequence":1,"server_image":"sha256:`+strings.Repeat("c", 64)+
		`","clients":[{"name":"reddington-v0.88.0-linux-amd64.zip","sha256":"`+strings.Repeat("a", 64)+`"}]}`)
	client := filepath.Join(dir, "client-release.json")
	if code, _, stderr := runCmd("sign", "--key", priv, "--draft", clientDraft, "--out", client); code != 0 {
		t.Fatalf("sign a client release: %d %s", code, stderr)
	}
	code, stdout, stderr = runCmd("verify", "--file", client, "--release-key", pub)
	if code != 2 || strings.Contains(stdout, "accepted") || !strings.Contains(stderr, "--root-key is required") {
		t.Fatalf("client release without a root key: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	_, rootPub, _ := keygen(t, dir, "root")
	if code, stdout, stderr := runCmd("verify", "--file", client, "--release-key", pub, "--root-key", rootPub); code != 0 || !strings.Contains(stdout, "accepted: release 0.88.0") {
		t.Fatalf("client release with a root key: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// releaseKeyID is the key id of the release key that signs the reddington-tools releases. The public half is committed in
// release/release-key.pub, where a project pins it; this test keeps the file and the id in the docs from drifting apart.
const releaseKeyID = "9e66290c8ba43acee7c6dacd00633d64f31fd8992dc6198edf3eea49fef419e5"

func TestTheCommittedReleasePublicKeyIsTheOneTheDocsName(t *testing.T) {
	path := filepath.Join("..", "..", "release", "release-key.pub")
	pub, err := readPublicKey(path)
	if err != nil {
		t.Fatalf("the committed release public key does not read: %v", err)
	}
	if got := releasesign.KeyID(pub); got != releaseKeyID {
		t.Fatalf("release/release-key.pub has key id %s, want %s", got, releaseKeyID)
	}
	docs, err := os.ReadFile(filepath.Join("..", "..", "docs", "release-signing.md"))
	if err != nil || !strings.Contains(string(docs), releaseKeyID) || !strings.Contains(string(docs), "release/release-key.pub") {
		t.Fatalf("docs/release-signing.md does not name the key id and the file: %v", err)
	}
	// It is a key that verifies: a tools release signed with a throwaway key is refused by it, and one it would sign is not
	// confusable with the root key.
	dir := t.TempDir()
	priv, _, _ := keygen(t, dir, "throwaway")
	draft := writeFile(t, dir, "draft.json", `{"version":"0.88.0","files":[{"name":"x","sha256":"`+sha("x")+`"}]}`)
	out := filepath.Join(dir, "tools.json")
	if code, _, stderr := runCmd("sign", "--key", priv, "--draft", draft, "--out", out); code != 0 {
		t.Fatalf("sign: %d %s", code, stderr)
	}
	if code, _, stderr := runCmd("verify", "--file", out, "--release-key", path); code != 1 || !strings.Contains(stderr, "key-not-current") {
		t.Fatalf("a file signed by another key was not refused by the committed key: exit %d, stderr %q", code, stderr)
	}
}

func TestADraftThatIsNeitherAReleaseNorAToolsReleaseIsRefused(t *testing.T) {
	dir := t.TempDir()
	priv, _, _ := keygen(t, dir, "release")
	draft := writeFile(t, dir, "draft.json", `{"version":"0.88.0","files":[{"name":"x","sha256":"`+sha("x")+`"}],"extra":1}`)
	if code, _, stderr := runCmd("sign", "--key", priv, "--draft", draft, "--out", filepath.Join(dir, "out.json")); code != 1 ||
		!strings.Contains(stderr, "not a tools release") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}
