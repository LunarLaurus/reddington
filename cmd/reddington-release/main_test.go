package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/platform"
	"reddington/internal/releasesign"
)

// runCmd runs the command and returns its exit code and output.
func runCmd(args ...string) (int, string, string) {
	var out, errw bytes.Buffer
	code := run(args, &out, &errw)
	return code, out.String(), errw.String()
}

// keygen runs on every OS, Windows included, and both key files it writes are owner-only: mode 0600 on Linux and macOS,
// and on Windows a protected DACL for the current user alone (platform.CheckOwnerOnly reads the real DACL back there).
func TestKeygenWritesOwnerOnlyKeys(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	code, out, errw := runCmd("keygen", "--private-key", priv, "--public-key", pub)
	if code != 0 || !strings.HasPrefix(out, "public_key: ") {
		t.Fatalf("keygen on Windows: exit %d, stdout %q, stderr %q", code, out, errw)
	}
	for _, path := range []string{priv, pub} {
		if err := platform.CheckOwnerOnly(path); err != nil {
			t.Errorf("%s is not owner-only: %v", path, err)
		}
	}
	if _, _, err := readPrivateKey(priv); err != nil {
		t.Fatalf("the private key does not read back: %v", err)
	}
}

// If the protection read back after writing is not owner-only, keygen removes both files, prints no key and fails.
func TestKeygenRemovesKeysThatAreNotOwnerOnly(t *testing.T) {
	saved := checkOutputFile
	checkOutputFile = func(string) error { return platform.ErrNotOwnerOnly }
	t.Cleanup(func() { checkOutputFile = saved })
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	code, out, errw := runCmd("keygen", "--private-key", priv, "--public-key", pub)
	if code != 1 || out != "" || !strings.Contains(errw, "not owner-only") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errw)
	}
	for _, path := range []string{priv, pub} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s was left behind", path)
		}
	}
}

// keygen makes a key pair under dir and returns the two paths and the key id it printed.
func keygen(t *testing.T, dir, name string) (priv, pub, keyID string) {
	t.Helper()
	priv, pub = filepath.Join(dir, name+".key"), filepath.Join(dir, name+".pub")
	code, out, errw := runCmd("keygen", "--private-key", priv, "--public-key", pub)
	if code != 0 {
		t.Fatalf("keygen: %d %s", code, errw)
	}
	seed, err := os.ReadFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	// Search for the bare base64 seed, not the whole line: a leak without the prefix is still a leak.
	secret := strings.TrimPrefix(strings.TrimSpace(string(seed)), releasesign.PrivateKeyPrefix)
	if len(secret) != 44 || strings.Contains(out+errw, secret) {
		t.Fatal("keygen printed the private key, or wrote no prefixed seed")
	}
	for _, path := range []string{priv, pub} {
		if err := platform.CheckOwnerOnly(path); err != nil {
			t.Errorf("%s is not owner-only: %v", path, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", path, info.Mode().Perm())
		}
	}
	pubText, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	key, err := releasesign.ParsePublicKey(string(pubText))
	if err != nil {
		t.Fatal(err)
	}
	keyID = releasesign.KeyID(key)
	want := "public_key: " + releasesign.EncodePublicKey(key) + "\nkey_id: " + keyID + "\n"
	if out != want {
		t.Fatalf("keygen printed %q, want %q", out, want)
	}
	return priv, pub, keyID
}

func TestKeygenRefusesToReplaceAFileAndNeedsBothPaths(t *testing.T) {
	dir := t.TempDir()
	priv, pub, _ := keygen(t, dir, "release")
	before, err := os.ReadFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCmd("keygen", "--private-key", priv, "--public-key", filepath.Join(dir, "new.pub")); code == 0 ||
		out != "" {
		t.Fatalf("keygen replaced a private key: %d %q", code, out)
	}
	after, err := os.ReadFile(priv)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("the private key file changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "new.pub")); !os.IsNotExist(err) {
		t.Fatal("a refused keygen left a public key behind")
	}
	if code, _, _ := runCmd("keygen", "--private-key", filepath.Join(dir, "x.key"), "--public-key", pub); code == 0 {
		t.Fatal("keygen replaced a public key")
	}
	if code, _, _ := runCmd("keygen", "--private-key", filepath.Join(dir, "y.key")); code != 2 {
		t.Fatal("keygen ran without --public-key")
	}
	if code, _, _ := runCmd("keygen"); code != 2 {
		t.Fatal("keygen ran without paths")
	}
	if code, _, _ := runCmd(); code != 2 {
		t.Fatal("no command was not a usage error")
	}
}

// The whole round trip: two keys, a signed release with its zips, statements, and the refusals the CLI reports.
func TestSignVerifyAndRootSign(t *testing.T) {
	dir := t.TempDir()
	rootKey, rootPub, _ := keygen(t, dir, "root")
	releaseKey, releasePub, releaseID := keygen(t, dir, "release")
	_, otherPub, _ := keygen(t, dir, "other")

	zips := map[string][]byte{"reddington-linux-amd64.zip": []byte("linux"), "reddington-windows-amd64.zip": []byte("win")}
	var clients []string
	for name, body := range zips {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		clients = append(clients, `{"name":"`+name+`","sha256":"`+hex.EncodeToString(sum[:])+`"}`)
	}
	draft := filepath.Join(dir, "draft.json")
	doc := "{\n  \"version\": \"0.73.0\",\n  \"sequence\": 10,\n  \"server_image\": \"sha256:" + strings.Repeat("c", 64) +
		"\",\n  \"clients\": [" + strings.Join(clients, ", ") + "]\n}\n"
	if err := os.WriteFile(draft, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(dir, "out", "release.json")
	code, out, errw := runCmd("sign", "--key", releaseKey, "--draft", draft, "--out", release)
	if code != 0 || !strings.Contains(out, "channel: stable") || !strings.Contains(out, "key_id: "+releaseID) {
		t.Fatalf("sign: %d %q %s", code, out, errw)
	}
	if code, _, _ := runCmd("sign", "--key", releaseKey, "--draft", draft, "--out", release); code == 0 {
		t.Fatal("sign replaced a release file")
	}

	verify := func(extra ...string) (int, string, string) {
		return runCmd(append([]string{"verify", "--file", release, "--root-key", rootPub, "--release-key", releasePub},
			extra...)...)
	}
	code, out, errw = verify("--installed", "0.72.0", "--release-sequence", "9",
		"--zip", filepath.Join(dir, "reddington-linux-amd64.zip"), "--zip", filepath.Join(dir, "reddington-windows-amd64.zip"))
	if code != 0 || !strings.Contains(out, "accepted: release 0.73.0 (stable), sequence 10") ||
		strings.Count(out, "zip ok: ") != 2 {
		t.Fatalf("verify: %d %q %s", code, out, errw)
	}

	refusals := map[string][]string{
		"version-not-newer":   {"--installed", "0.73.0"},
		"sequence-not-higher": {"--release-sequence", "10"},
		"key-not-current":     {"--release-key", otherPub},
		"invalid-state":       {"--release-key", rootPub},
		"--installed":         {"--installed", "v0.72.0"},
	}
	for reason, extra := range refusals {
		if code, _, errw := verify(extra...); code != 1 || !strings.Contains(errw, reason) {
			t.Errorf("%s: exit %d, %s", reason, code, errw)
		}
	}
	tampered := filepath.Join(dir, "reddington-linux-amd64.zip")
	if err := os.WriteFile(tampered, []byte("linux, changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Nothing is printed as accepted until every check has passed, the zips included.
	good := filepath.Join(dir, "reddington-windows-amd64.zip")
	if code, out, errw := verify("--zip", good, "--zip", tampered); code != 1 || out != "" ||
		!strings.Contains(errw, "zip-digest-mismatch") {
		t.Errorf("a changed zip: exit %d, stdout %q, %s", code, out, errw)
	}
	data, err := os.ReadFile(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, bytes.Replace(data, []byte("0.73.0"), []byte("0.74.0"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errw := verify(); code != 1 || !strings.Contains(errw, "bad-signature") {
		t.Errorf("a changed release file: exit %d, %s", code, errw)
	}

	// Root statements: a revocation of the release key, verified as a client at root sequence 0 would.
	statement := filepath.Join(dir, "revoke.json")
	code, out, errw = runCmd("root-sign", "--root-key", rootKey, "--type", "revoke", "--sequence", "1", "--key-id",
		releaseID, "--out", statement)
	if code != 0 || !strings.Contains(out, "type: reddington-revoke-v1") {
		t.Fatalf("root-sign: %d %q %s", code, out, errw)
	}
	if code, out, errw := runCmd("verify", "--file", statement, "--root-key", rootPub); code != 0 ||
		!strings.Contains(out, "accepted: reddington-revoke-v1, sequence 1, "+releaseID) {
		t.Fatalf("verify statement: %d %q %s", code, out, errw)
	}
	if code, _, errw := runCmd("verify", "--file", statement, "--root-key", rootPub, "--root-sequence", "1"); code != 1 ||
		!strings.Contains(errw, "sequence-not-higher") {
		t.Errorf("a replayed statement: exit %d, %s", code, errw)
	}
	if code, _, errw := runCmd("verify", "--file", statement, "--root-key", releasePub); code != 1 ||
		!strings.Contains(errw, "bad-signature") {
		t.Errorf("a statement checked against the wrong root: exit %d, %s", code, errw)
	}

	change := filepath.Join(dir, "change.json")
	if code, _, errw := runCmd("root-sign", "--root-key", rootKey, "--type", "key-change", "--sequence", "2", "--new-key",
		releasePub, "--out", change); code != 0 {
		t.Fatalf("root-sign key-change: %s", errw)
	}
	if code, out, _ := runCmd("verify", "--file", change, "--root-key", rootPub, "--root-sequence", "1"); code != 0 ||
		!strings.Contains(out, releaseID) {
		t.Fatalf("verify key change: %d %q", code, out)
	}
	unblock := filepath.Join(dir, "unblock.json")
	if code, _, errw := runCmd("root-sign", "--root-key", rootKey, "--type", "unblock", "--sequence", "3", "--version",
		"0.73.0", "--out", unblock); code != 0 {
		t.Fatalf("root-sign unblock: %s", errw)
	}
	for _, bad := range [][]string{
		{"--type", "grant", "--sequence", "4"},
		{"--type", "revoke", "--sequence", "0", "--key-id", releaseID},
		{"--type", "unblock", "--sequence", "4"},
		{"--type", "unblock", "--sequence", "4", "--version", "0.73.0", "--key-id", releaseID},
	} {
		args := append([]string{"root-sign", "--root-key", rootKey, "--out", filepath.Join(dir, "bad.json")}, bad...)
		if code, _, _ := runCmd(args...); code == 0 {
			t.Errorf("root-sign %v was accepted", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "bad.json")); !os.IsNotExist(err) {
		t.Fatal("a refused root-sign left a file behind")
	}

	// A private key file given where a public key belongs is refused, so a seed never lands in a public statement.
	leak := filepath.Join(dir, "leak.json")
	if code, _, _ := runCmd("root-sign", "--root-key", rootKey, "--type", "key-change", "--sequence", "4", "--new-key",
		releaseKey, "--out", leak); code == 0 {
		t.Fatal("root-sign put a private key file into a key change")
	}
	if _, err := os.Stat(leak); !os.IsNotExist(err) {
		t.Fatal("a refused key change left a statement behind")
	}
	if code, _, _ := runCmd("verify", "--file", release, "--root-key", rootKey, "--release-key", releasePub); code == 0 {
		t.Fatal("verify took a private key file as the root public key")
	}
}
