package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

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
	// HashVersion is the version of ConfigHash. It must be config.HashVersion (2): a project registered with the hash of
	// an older version is refused and must be registered again with the hash that reddington-config-check prints.
	HashVersion int    `json:"hash_version"`
	Repo        string `json:"repo"`
	BaseCommit  string `json:"base_commit"`
	CompilerID  string `json:"compiler_id"`
	PublicKey   string `json:"public_key"`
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

	// The fields below are optional: zero or empty takes the default, so a config file written before they existed is
	// unchanged and a file with none of them stays byte-identical when it is saved.

	// ReservedPorts lists the port ranges the listener refuses, "8000-8999,9100"; "none" refuses nothing. Empty takes
	// DefaultReservedPorts.
	ReservedPorts string `json:"reserved_ports,omitempty"`
	// ConnectTTLSeconds is how long a connection code waits for the operator (default 600).
	ConnectTTLSeconds int `json:"connect_ttl_seconds,omitempty"`
	// MaxPendingPerIP is how many unapproved connection requests one source may hold (default 5).
	MaxPendingPerIP int `json:"max_pending_per_ip,omitempty"`
	// MaxPendingTotal bounds the table of unapproved connection requests (default 1000).
	MaxPendingTotal int `json:"max_pending_total,omitempty"`
	// SignatureWindowSeconds is how far a signed request's time may differ from the server's clock (default 300).
	SignatureWindowSeconds int `json:"signature_window_seconds,omitempty"`
	// ReadHeaderTimeout bounds how long a client may take to send request headers on the admin listener. It is a run-time
	// setting only and is never written to the file. Zero takes DefaultReadHeaderTimeout.
	ReadHeaderTimeout time.Duration `json:"-"`
	// AllowHTTP lets the server serve a project whose config names a plain http server.url on a private network.
	AllowHTTP bool `json:"allow_http,omitempty"`
}

// DefaultReservedPorts is the range the 8000s keep free for other services on the reference host.
const DefaultReservedPorts = "8000-8999"

// DefaultReadHeaderTimeout is how long a client may take to send request headers.
const DefaultReadHeaderTimeout = 5 * time.Second

// connectTTL is how long a connection code waits for the operator.
func (c Config) connectTTL() time.Duration {
	if c.ConnectTTLSeconds > 0 {
		return time.Duration(c.ConnectTTLSeconds) * time.Second
	}
	return connectTTL
}

// maxPending returns the per-source and total limits of waiting connection requests.
func (c Config) maxPending() (perIP, total int) {
	perIP, total = maxPendingPerIP, maxPendingTotal
	if c.MaxPendingPerIP > 0 {
		perIP = c.MaxPendingPerIP
	}
	if c.MaxPendingTotal > 0 {
		total = c.MaxPendingTotal
	}
	return perIP, total
}

// signatureWindow is how far a signed request's time may differ from the server clock.
func (c Config) signatureWindow() time.Duration {
	if c.SignatureWindowSeconds > 0 {
		return time.Duration(c.SignatureWindowSeconds) * time.Second
	}
	return signatureWindow
}

// readHeaderTimeout is the admin listener's header timeout.
func (c Config) readHeaderTimeout() time.Duration {
	if c.ReadHeaderTimeout > 0 {
		return c.ReadHeaderTimeout
	}
	return DefaultReadHeaderTimeout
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

// validateListenAddress rejects malformed addresses and the reserved port ranges. An empty address falls back to the
// loopback default; an empty reserved list takes DefaultReservedPorts.
func validateListenAddress(addr, reserved string) error {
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
	ranges, err := ParsePortRanges(reserved)
	if err != nil {
		return err
	}
	for _, r := range ranges {
		if port >= r[0] && port <= r[1] {
			return fmt.Errorf("listen port %d is in the reserved range %d-%d", port, r[0], r[1])
		}
	}
	return nil
}

// ParsePortRanges reads "8000-8999,9100" into inclusive ranges. Empty means DefaultReservedPorts and "none" means no range.
func ParsePortRanges(spec string) ([][2]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = DefaultReservedPorts
	}
	if strings.EqualFold(spec, "none") {
		return nil, nil
	}
	var ranges [][2]int
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		first, err := strconv.Atoi(strings.TrimSpace(lo))
		last := first
		if err == nil && isRange {
			last, err = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err != nil || first < 1 || last > 65535 || first > last {
			return nil, fmt.Errorf("invalid reserved port range %q (want N or N-M, 1 to 65535)", part)
		}
		ranges = append(ranges, [2]int{first, last})
	}
	return ranges, nil
}
