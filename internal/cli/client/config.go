package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"reddington/internal/assets"
	"reddington/internal/config"
	"reddington/internal/platform"
	"reddington/internal/rom"
	rds "reddington/internal/settings"
)

const defaultRepo = rds.DefaultDecompRepo

type options struct {
	Repo        string
	Server      string
	ConfigPath  string
	Tidy        bool
	ConfirmTidy bool
	StatusPort  int
	Once        bool
	TrustFP     string
	ROM         string
	// StatusHeaderTimeout bounds how long a status page client may take to send its request headers.
	StatusHeaderTimeout time.Duration
	// AllowHTTP accepts a plain http server URL on a private network.
	AllowHTTP bool
}

// parseOptions reads the command line, then the environment, for the settings a run takes. The repository and the server
// carry no default here: the resolver ranks the local settings file and the project config below the environment.
func parseOptions(args []string, stderr io.Writer) (options, error) {
	return parseOptionsEnv(args, stderr, rds.ProcessEnv)
}

// parseOptionsEnv is parseOptions with the environment given, so a test can supply one.
func parseOptionsEnv(args []string, stderr io.Writer, env rds.Lookup) (options, error) {
	var opts options
	fs := flag.NewFlagSet("reddington", flag.ContinueOnError)
	fs.SetOutput(stderr)
	set := rds.New(fs, env)
	set.StringVar(&opts.Repo, rds.ClientRepo.WithDefault(""))
	set.StringVar(&opts.Server, rds.ServerURL)
	set.StringVar(&opts.ConfigPath, rds.ClientConfig)
	set.BoolVar(&opts.Tidy, rds.ClientTidy)
	set.BoolVar(&opts.ConfirmTidy, rds.ClientConfirmTidy)
	set.IntVar(&opts.StatusPort, rds.ClientStatusPort)
	set.BoolVar(&opts.Once, rds.ClientOnce)
	set.StringVar(&opts.TrustFP, rds.ClientTrustFingerprint)
	var target string
	set.StringVar(&target, rds.Target)
	set.StringVar(&opts.ROM, rds.ClientROM)
	set.DurationVar(&opts.StatusHeaderTimeout, rds.ClientStatusHeaderTimeout)
	set.BoolVar(&opts.AllowHTTP, rds.AllowHTTP)
	if err := set.Parse(args); err != nil {
		return options{}, err
	}
	if target != "" && opts.ROM != "" && target != opts.ROM && set.Source(rds.Target.Key) == "flag" {
		return options{}, fmt.Errorf("--target and --rom name different files; give one")
	}
	if set.Source(rds.Target.Key) == "flag" {
		opts.ROM = firstNonEmpty(target, opts.ROM)
	} else {
		opts.ROM = firstNonEmpty(opts.ROM, target) // the flag --rom outranks the variable
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments")
	}
	return opts, nil
}

// localConfig is the contributor's own settings. It holds URLs and pins only:
// no tokens, credentials or identity secrets belong here.
type localConfig struct {
	Repo       string `json:"repo,omitempty"`
	Server     string `json:"server,omitempty"`
	ProjectID  string `json:"project_id,omitempty"`
	ConfigHash string `json:"config_hash,omitempty"`
	// HashVersion is the version of ConfigHash as saved. State saved before the version existed has none, and its project
	// id and hash are those of the retired version 1: they are dropped and read again from the repository's config.
	HashVersion   int               `json:"hash_version,omitempty"`
	Pinned        map[string]string `json:"pinned_fingerprints,omitempty"`
	AssetManifest string            `json:"assets_manifest,omitempty"`
	AssetRoot     string            `json:"assets_root,omitempty"`
	ROMPath       string            `json:"rom_path,omitempty"`
	ROM           rom.Resolution    `json:"rom,omitempty"`
}

func loadLocalConfig(filePath string) (localConfig, error) {
	var cfg localConfig
	data, err := os.ReadFile(filePath) //nolint:gosec // G304: the path is the caller's own config file
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("read local config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err == nil {
		return cfg, nil
	}
	// A hand-written "key = value" form kept for convenience; never a place
	// for secrets.
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "repo":
			cfg.Repo = value
		case "server":
			cfg.Server = value
		case "project_id":
			cfg.ProjectID = value
		case "config_hash":
			cfg.ConfigHash = value
		case "hash_version":
			cfg.HashVersion, _ = strconv.Atoi(value)
		case "assets_manifest":
			cfg.AssetManifest = value
		case "assets_root":
			cfg.AssetRoot = value
		case "rom_path":
			cfg.ROMPath = value
		}
	}
	return cfg, nil
}

func saveLocalConfig(filePath string, cfg localConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return platform.WriteFileAtomic(filePath, append(data, '\n'), 0o600)
}

type settings struct {
	Repo            string
	Server          string
	ProjectID       string
	ConfigHash      string
	Fingerprint     string
	ServerPublicKey string // base64 signing-key pin declared by the repo config
	LocalPath       string
	Pinned          map[string]string
	AssetManifest   string
	AssetRoot       string
	// ROMName and ROMHashes declare the contributor's own copy of the target: the [rom] table of a ROM project, or the
	// [target] table of an executable project.
	ROMName   string
	ROMHashes []string
}

// repoConfigHints is what the resolver needs from a project's config file.
// A fully valid .reddington/config.toml is parsed by the strict config package,
// giving a canonical project id and hash; the loose reader remains as a
// compatibility fallback for older, minimal config shapes.
type repoConfigHints struct {
	ProjectID       string
	ServerURL       string
	ServerPublicKey string
	AssetManifest   string
	ConfigBytes     []byte
	ConfigHash      string
	ROMName         string
	ROMHashes       []string
}

func parseRepoConfigHints(data []byte) repoConfigHints { return parseRepoConfigHintsWith(data, false) }

// parseRepoConfigHintsWith is parseRepoConfigHints for a config whose server.url may be an http URL on a private network.
func parseRepoConfigHintsWith(data []byte, allowHTTP bool) repoConfigHints {
	if c, err := config.ParseWith(data, config.Options{AllowHTTP: allowHTTP}); err == nil && config.Validate(c) == nil {
		hash, hashErr := config.ConfigHash(c)
		id := c.Project.ID
		if hashErr == nil {
			name, hashes := c.ROM.Name, c.ROM.AcceptedHashes()
			if c.Target != nil {
				name, hashes = c.Target.Name, c.Target.AcceptedHashes()
			}
			return repoConfigHints{
				ProjectID:       id,
				ServerURL:       c.Server.URL,
				ServerPublicKey: c.Server.PublicKey,
				AssetManifest:   c.Assets.Manifest,
				ConfigBytes:     append([]byte(nil), data...),
				ConfigHash:      hash,
				ROMName:         name,
				ROMHashes:       hashes,
			}
		}
	}
	h := repoConfigHints{ConfigBytes: append([]byte(nil), data...)}
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch section + "." + key {
		case "project.id":
			h.ProjectID = value
		case "server.url":
			h.ServerURL = value
		case "server.public_key":
			h.ServerPublicKey = value
		case "assets.manifest":
			h.AssetManifest = value
		case "rom.name", "target.name":
			h.ROMName = value
		case "rom.sha256", "target.sha256":
			trimmed := strings.TrimSpace(value)
			trimmed = strings.Trim(trimmed, "[]")
			for _, part := range strings.Split(trimmed, ",") {
				if hash := strings.Trim(strings.TrimSpace(part), `"'`); hash != "" {
					h.ROMHashes = append(h.ROMHashes, hash)
				}
			}
		}
	}
	return h
}

// resolver implements CLI > env > local settings > repo config > default.
type resolver struct {
	Opts            options
	Env             func(string) string
	Local           localConfig
	FetchRepoConfig func(context.Context, string) ([]byte, error)
	App             string
}

func (r *resolver) Resolve(ctx context.Context) (settings, error) {
	env := r.Env
	if env == nil {
		env = rds.ProcessEnv
	}
	local := r.Local
	// A project id and hash saved by a client of hash version 1 name a registration that no longer exists: drop them, and
	// read the repository's config again (a saved asset manifest would otherwise stop that fetch).
	staleState := (local.ConfigHash != "" || local.ProjectID != "") && local.HashVersion != config.HashVersion
	if staleState {
		local.ProjectID, local.ConfigHash = "", ""
	}
	repo := firstNonEmpty(r.Opts.Repo, rds.FromEnv(env, rds.ClientRepo), local.Repo, defaultRepo)
	server := firstNonEmpty(r.Opts.Server, rds.FromEnv(env, rds.ServerURL), local.Server)

	var hints repoConfigHints
	if (local.AssetManifest == "" || staleState) && r.FetchRepoConfig != nil {
		data, err := r.FetchRepoConfig(ctx, repo)
		if err != nil {
			return settings{}, fmt.Errorf("fetch repo config: %w", err)
		}
		hints = parseRepoConfigHintsWith(data, r.Opts.AllowHTTP)
		if server == "" {
			server = hints.ServerURL
		}
	}
	server, err := normalizeServerURLWith(server, r.Opts.AllowHTTP)
	if err != nil {
		return settings{}, err
	}
	projectID := firstNonEmpty(local.ProjectID, hints.ProjectID, deriveProjectID(repo))
	if !safeComponent(projectID) {
		return settings{}, fmt.Errorf("invalid project id %q", projectID)
	}
	configHash := local.ConfigHash
	if configHash == "" {
		configHash = hints.ConfigHash
	}
	if configHash == "" {
		if len(hints.ConfigBytes) != 0 {
			configHash = shaHex(hints.ConfigBytes)
		} else {
			sum := sha256.Sum256([]byte(repo + "\x00" + projectID))
			configHash = hex.EncodeToString(sum[:])
		}
	}
	fingerprint := ""
	if server != "" {
		fingerprint, err = fingerprintOfWith(server, r.Opts.AllowHTTP)
		if err != nil {
			return settings{}, err
		}
	}
	localPath := r.Opts.ConfigPath
	if localPath == "" {
		stateDir, err := platform.StateDir(r.App)
		if err != nil {
			return settings{}, err
		}
		localPath = filepath.Join(stateDir, "local.json")
	}
	pinned := make(map[string]string, len(local.Pinned))
	for key, value := range local.Pinned {
		pinned[key] = value
	}
	return settings{
		Repo: repo, Server: server, ProjectID: projectID, ConfigHash: configHash,
		Fingerprint: fingerprint, ServerPublicKey: hints.ServerPublicKey,
		LocalPath: localPath, Pinned: pinned,
		AssetManifest: local.AssetManifest, AssetRoot: local.AssetRoot,
		ROMName: hints.ROMName, ROMHashes: hints.ROMHashes,
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func safeComponent(s string) bool {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func deriveProjectID(repo string) string {
	var base string
	if u, err := url.Parse(repo); err == nil && u.Path != "" {
		base = path.Base(u.Path)
	} else {
		base = filepath.Base(repo)
	}
	base = strings.TrimSuffix(base, ".git")
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-._")
	if out == "" {
		return "project"
	}
	return out
}

// plainHTTPAllowed says whether a URL that is not https may be used: a loopback host always, and with allowHTTP an http URL
// to a private-network host (see config.HTTPHostAllowed).
func plainHTTPAllowed(u *url.URL, allowHTTP bool) bool {
	host := u.Hostname()
	return platform.IsLoopbackHost(host) || allowHTTP && u.Scheme == "http" && config.HTTPHostAllowed(host)
}

func normalizeServerURL(raw string) (string, error) { return normalizeServerURLWith(raw, false) }

// normalizeServerURLWith is normalizeServerURL where, when allowHTTP is set, a plain http URL to a private-network host
// (see config.HTTPHostAllowed) is accepted as well as a loopback one.
func normalizeServerURLWith(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid server URL")
	}
	if u.User != nil {
		u.User = nil
	}
	if u.Scheme != "https" && !plainHTTPAllowed(u, allowHTTP) {
		return "", fmt.Errorf("server URL must use https")
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func fingerprintOf(server string) (string, error) { return fingerprintOfWith(server, false) }

// fingerprintOfWith is fingerprintOf for a server URL that may be an allowed http one.
func fingerprintOfWith(server string, allowHTTP bool) (string, error) {
	clean, err := normalizeServerURLWith(server, allowHTTP)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:]), nil
}

func displayURL(raw string) string {
	return assets.SafeRef(raw)
}

func checkTrust(s settings, supplied string) error {
	if s.Server == "" {
		return nil
	}
	if s.Pinned[s.Server] == s.Fingerprint {
		return nil
	}
	if supplied != "" && supplied == s.Fingerprint {
		return nil
	}
	return fmt.Errorf("server %s is not trusted: fingerprint %s; re-run with --trust-server-fingerprint=%s to approve it", displayURL(s.Server), s.Fingerprint, s.Fingerprint)
}

func persistTrust(s settings) error {
	if s.Server == "" {
		return nil
	}
	pinned := make(map[string]string, len(s.Pinned)+1)
	for key, value := range s.Pinned {
		pinned[key] = value
	}
	pinned[s.Server] = s.Fingerprint
	cfg, err := loadLocalConfig(s.LocalPath)
	if err != nil {
		return err
	}
	// Remember the first-use settings so the next launch needs neither flags
	// nor network discovery, and never persist credential-bearing raw URLs.
	cfg.Repo = s.Repo
	cfg.Server = s.Server
	cfg.ProjectID = s.ProjectID
	cfg.ConfigHash = s.ConfigHash
	cfg.HashVersion = config.HashVersion
	cfg.AssetManifest = s.AssetManifest
	cfg.AssetRoot = s.AssetRoot
	cfg.Pinned = pinned
	return saveLocalConfig(s.LocalPath, cfg)
}
