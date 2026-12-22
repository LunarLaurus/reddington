package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"reddington/internal/platform"
)

const (
	// DefaultListenAddr is the loopback-only bind address for the trusted local
	// stack. The 8000-8999 range is reserved for other agents and never used.
	DefaultListenAddr = "127.0.0.1:7071"
	DefaultPort       = 7071
	// DefaultLeaseTTLSeconds is five minutes.
	DefaultLeaseTTLSeconds = 300
	// DefaultShardCount is used when a project does not pin one.
	DefaultShardCount = 512
)

// ProjectConfig is one registered project as stored in the JSON config file.
type ProjectConfig struct {
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	Repo       string `json:"repo"`
	BaseCommit string `json:"base_commit"`
	CompilerID string `json:"compiler_id"`
	PublicKey  string `json:"public_key"`
	// VerifierPublicKey (base64, optional) is the key of the project's trusted verifier, which alone may confirm a claimed match.
	VerifierPublicKey string `json:"verifier_public_key,omitempty"`
	// ConfigPath is the project's .reddington/config.toml on this machine. It is optional: the command loads it to serve
	// the project's agent kit, after checking that its hash is ConfigHash. A project without it has no kit.
	ConfigPath string `json:"config_path,omitempty"`
	// RequireContributorKeys makes /lease, /giveup and /result for this project carry a signature from a connected
	// contributor's key. Off by default; a project that never sets it behaves as before.
	RequireContributorKeys bool `json:"require_contributor_keys,omitempty"`
}

// Config is the server's on-disk configuration shape.
type Config struct {
	ListenAddress   string          `json:"listen_address"`
	SigningKeyPath  string          `json:"signing_key_path"`
	StateDir        string          `json:"state_dir"`
	LeaseTTLSeconds int             `json:"lease_ttl_seconds"`
	Projects        []ProjectConfig `json:"projects"`
}

// DefaultConfig returns a fail-closed starting point bound to loopback.
func DefaultConfig() Config {
	return Config{
		ListenAddress:   DefaultListenAddr,
		LeaseTTLSeconds: DefaultLeaseTTLSeconds,
		Projects:        []ProjectConfig{},
	}
}

// DefaultConfigPath is where the CLI looks when --config is not supplied.
func DefaultConfigPath() (string, error) {
	dir, err := platform.DataDir(platform.AppName)
	if err != nil {
		return "", err
	}
	return dir + string(os.PathSeparator) + "server.json", nil
}

// LoadConfig reads a JSON config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the config path is the operator's argument by design
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	return &cfg, nil
}

// SaveConfig writes cfg atomically, so a crash cannot leave a half config.
func SaveConfig(path string, cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')
	if err := platform.WriteFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", path, err)
	}
	return nil
}

// LoadOrCreateConfig loads path, or writes and returns DefaultConfig when the
// file does not yet exist.
func LoadOrCreateConfig(path string) (*Config, error) {
	cfg, err := LoadConfig(path)
	if err == nil {
		return cfg, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	defaultCfg := DefaultConfig()
	if err := SaveConfig(path, defaultCfg); err != nil {
		return nil, err
	}
	return &defaultCfg, nil
}

// validateListenAddress rejects malformed addresses and the reserved 8000
// range. An empty address falls back to the loopback default.
func validateListenAddress(addr string) error {
	if addr == "" {
		addr = DefaultListenAddr
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid listen port %q in %q", portStr, addr)
	}
	if port >= 8000 && port <= 8999 {
		return fmt.Errorf("listen port %d is in the reserved 8000 range", port)
	}
	return nil
}
