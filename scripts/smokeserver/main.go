// Command smokeserver is the credential-free fixture server used by the
// binary-level smoke test in docs/smoke-test.md. It generates a stand-in ROM
// and a tiny asset, serves a signed manifest and the asset over loopback HTTP,
// then executes the REAL reddington binary with --once --target and checks what it
// did. No real ROM, token, tunnel or external network is involved, and every
// fixture hash is computed from bytes generated here - never invented.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"reddington/internal/assets"
	"reddington/internal/config"
	"reddington/internal/protocol"
)

// Measured once with internal/verify.HashDir at this public-repo commit;
// see docs/N64-IDO53.md. It only makes the temporary config strict-valid.
const (
	measuredCompilerDirSHA256 = "dd80453f18d1aaf87ccd2be74e0aa4887474b146fb35e89c0140ded63d02866c"
	pinnedPublicCommit        = "a1f8ceaca117b1e23c7a345d1d1be3846d859c3c"
)

type localSettings struct {
	Repo          string            `json:"repo,omitempty"`
	Server        string            `json:"server,omitempty"`
	ProjectID     string            `json:"project_id,omitempty"`
	ConfigHash    string            `json:"config_hash,omitempty"`
	Pinned        map[string]string `json:"pinned_fingerprints,omitempty"`
	AssetManifest string            `json:"assets_manifest,omitempty"`
	AssetRoot     string            `json:"assets_root,omitempty"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "smokeserver:", err)
		os.Exit(1)
	}
}

func run() error {
	client := flag.String("client", "", "path to the built reddington binary")
	work := flag.String("work", "", "directory for generated fixtures")
	validate := flag.String("validate-manifest", "", "parse and print a manifest with the real assets parser, then exit")
	flag.Parse()
	if *validate != "" {
		data, err := os.ReadFile(*validate)
		if err != nil {
			return err
		}
		entries, err := assets.ParseManifest(data)
		if err != nil {
			return err
		}
		fmt.Printf("manifest %s: %d entries parsed by assets.ParseManifest\n", *validate, len(entries))
		for _, entry := range entries {
			fmt.Printf("  %s size=%d sha256=%s\n", entry.Name, entry.Size, entry.SHA256)
		}
		return nil
	}
	if *client == "" || *work == "" {
		return errors.New("--client and --work are required")
	}
	clientPath, err := filepath.Abs(*client)
	if err != nil {
		return err
	}
	workDir, err := filepath.Abs(*work)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		return err
	}

	// Deterministic stand-in bytes: the hashes below are measured from these
	// bytes, so the smoke test never needs a real ROM or an invented digest.
	romBytes := []byte("reddington smoke stand-in ROM - not a game dump\n")
	romPath := filepath.Join(workDir, "baserom.us.z64")
	if err := os.WriteFile(romPath, romBytes, 0o600); err != nil {
		return err
	}
	romHash := sha256Hex(romBytes)

	assetBytes := []byte("reddington smoke asset bytes\n")
	assetPath := filepath.Join(workDir, "smoke-asset.bin")
	if err := os.WriteFile(assetPath, assetBytes, 0o600); err != nil {
		return err
	}
	assetHash := sha256Hex(assetBytes)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	serverURL := "http://" + listener.Addr().String()
	serverFP := sha256Hex([]byte(serverURL))

	toml := fmt.Sprintf(`[project]
id = "smoke-project"
repo = "https://example.invalid/smoke-project"
base_commit = "%s"

[rom]
name = "baserom.us.z64"
sha256 = ["%s"]

[server]
url = "https://coordinator.invalid"
public_key = "%s"

[toolchain]
mode = "local"
compiler_dir = "tools/ido5.3_recomp"
compiler_id = "ido5.3-recomp"
compiler_dir_sha256 = "%s"
extra_assets = []

[assets]
manifest = "assets.json"

[build]
command = "make -j{n} VERSION=us QUIET=1"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = ["permute"]
shard_count = 512
salt = "%s"
`, pinnedPublicCommit, romHash, base64.StdEncoding.EncodeToString(pub), measuredCompilerDirSHA256, strings.Repeat("ab", 32))

	parsed, err := config.Parse([]byte(toml))
	if err != nil {
		return fmt.Errorf("fixture config parse: %w", err)
	}
	if err := config.Validate(parsed); err != nil {
		return fmt.Errorf("fixture config validate: %w", err)
	}
	configHash, err := config.ConfigHash(parsed)
	if err != nil {
		return fmt.Errorf("fixture config hash: %w", err)
	}
	configPath := filepath.Join(workDir, "config.toml")
	if err := os.WriteFile(configPath, []byte(toml), 0o600); err != nil {
		return err
	}

	manifest := []assets.AssetManifest{{
		Name: "smoke-asset.bin", URL: serverURL + "/smoke-asset.bin",
		SHA256: assetHash, Size: int64(len(assetBytes)),
	}}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(filepath.Join(workDir, "assets.json"), manifestBytes, 0o600); err != nil {
		return err
	}

	signed, err := protocol.SignEnvelope(priv, mustCanonical(protocol.Manifest{
		ProjectID:         "smoke-project",
		ConfigHash:        configHash,
		HashVersion:       config.HashVersion,
		Repo:              "https://example.invalid/smoke-project",
		BaseCommit:        pinnedPublicCommit,
		GeneratorVersions: map[string]string{},
		ShardCount:        512,
		AssetManifestURL:  serverURL + "/assets.json",
		ServerPublicKey:   base64.StdEncoding.EncodeToString(pub),
	}))
	if err != nil {
		return err
	}
	envelopeBytes, err := json.Marshal(signed)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/manifest", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("project") != "smoke-project" || r.URL.Query().Get("hash") != configHash {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(envelopeBytes)
	})
	serveManifest := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(manifestBytes)
	}
	// The real client's rawRepoConfigURL appends /.reddington/config.toml to
	// non-GitHub URLs, including loopback ones. Serve both the literal path and
	// the path the binary actually requests.
	mux.HandleFunc("/assets.json", serveManifest)
	mux.HandleFunc("/assets.json/.reddington/config.toml", serveManifest)
	mux.HandleFunc("/smoke-asset.bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(assetBytes)
	})
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpServer.Serve(listener) }()
	defer func() { _ = httpServer.Close() }()

	local := localSettings{
		Repo: configPath, Server: serverURL, ProjectID: "smoke-project",
		ConfigHash: configHash, Pinned: map[string]string{serverURL: serverFP},
	}
	localBytes, err := json.MarshalIndent(local, "", "  ")
	if err != nil {
		return err
	}
	localPath := filepath.Join(workDir, "local.json")
	if err := os.WriteFile(localPath, append(localBytes, '\n'), 0o600); err != nil {
		return err
	}

	argv := []string{
		"--config", localPath,
		"--repo", configPath,
		"--server", serverURL,
		"--once", "--target", romPath,
	}
	userData := filepath.Join(workDir, "user-data")
	if err := os.MkdirAll(userData, 0o750); err != nil {
		return err
	}
	fmt.Printf("smoke server: %s\n", serverURL)
	fmt.Printf("stand-in ROM: %s sha256=%s size=%d\n", romPath, romHash, len(romBytes))
	fmt.Printf("smoke config hash: %s\n", configHash)
	fmt.Printf("client command: %s %s\n", clientPath, strings.Join(argv, " "))

	cmd := exec.Command(clientPath, argv...) //nolint:gosec // G204: clientPath is the client binary under test, named by the operator on the command line
	cmd.Env = isolatedEnv(userData)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	fmt.Println("--- client stdout ---")
	fmt.Print(stdout.String())
	fmt.Println("--- client stderr ---")
	fmt.Print(stderr.String())
	fmt.Println("--- checks ---")
	if runErr != nil {
		return fmt.Errorf("client failed: %w", runErr)
	}
	out := stdout.String()
	for _, want := range []string{
		"asset smoke-asset.bin: ready (" + strconv.Itoa(len(assetBytes)) + " bytes)",
		"target baserom.us.z64: verified locally (" + strconv.Itoa(len(romBytes)) + " bytes, sha256 " + romHash + ")",
		"one-shot setup complete; status page not started",
	} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("client output missing %q", want)
		}
	}

	installed := filepath.Join(userData, "reddington", "assets", "smoke-project", configHash, "smoke-asset.bin")
	installedBytes, err := os.ReadFile(installed) //nolint:gosec // G304: the path is inside the smoke test's own work directory
	if err != nil {
		return fmt.Errorf("read installed asset: %w", err)
	}
	if !bytes.Equal(installedBytes, assetBytes) {
		return errors.New("installed asset bytes differ from fixture")
	}
	fmt.Printf("installed asset: %s sha256=%s size=%d\n", installed, assetHash, len(installedBytes))

	recordPath := filepath.Join(workDir, "rom.json")
	recordBytes, err := os.ReadFile(recordPath) //nolint:gosec // G304: the path is inside the smoke test's own work directory
	if err != nil {
		return fmt.Errorf("read ROM record: %w", err)
	}
	var record struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	if err := json.Unmarshal(recordBytes, &record); err != nil {
		return fmt.Errorf("decode ROM record: %w", err)
	}
	if record.Name != "baserom.us.z64" || record.SHA256 != romHash || record.Size != int64(len(romBytes)) {
		return fmt.Errorf("unexpected ROM record: %+v", record)
	}
	fmt.Printf("ROM fingerprint record: %s sha256=%s size=%d (no ROM bytes copied)\n", recordPath, record.SHA256, record.Size)
	fmt.Println("SMOKE_OK")
	return nil
}

func mustCanonical(v any) []byte {
	data, err := protocol.CanonicalJSON(v)
	if err != nil {
		panic(err)
	}
	return data
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// isolatedEnv keeps the smoke test out of the user's real reddington state on
// every platform: os.UserConfigDir honours APPDATA on Windows and
// XDG_CONFIG_HOME on POSIX.
func isolatedEnv(userData string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(key, "APPDATA") || strings.EqualFold(key, "XDG_CONFIG_HOME") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "APPDATA="+userData, "XDG_CONFIG_HOME="+userData)
}
