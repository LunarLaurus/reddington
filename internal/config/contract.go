// Package config parses, canonicalises and validates the .reddington/config.toml
// file that lives in a registered decomp repository.
//
// This file is the shared contract owned by the parent. Implementation legs must
// not edit it; add functions in other files in this package.
package config

// Project identifies the registered repository and its pinned base tree.
type Project struct {
	ID         string `toml:"id" json:"id"`
	Repo       string `toml:"repo" json:"repo"`
	BaseCommit string `toml:"base_commit" json:"base_commit"`
}

// ROM describes a contributor-supplied ROM. The file itself is never bundled.
type ROM struct {
	Name string `toml:"name" json:"name"`
	// Hashes is the set of known-good SHA-256 digests accepted for this ROM.
	// A contributor's file is accepted when it matches any entry.
	Hashes []string `toml:"sha256" json:"sha256"`
}

// AcceptedHashes returns a copy of the declared known-good hashes.
func (r ROM) AcceptedHashes() []string {
	return append([]string(nil), r.Hashes...)
}

// Server is the project's suggested coordinator. Contributor settings override it.
type Server struct {
	URL       string `toml:"url" json:"url"`
	PublicKey string `toml:"public_key" json:"public_key"`
}

// Toolchain declares the compiler identity, the compiler directory (hashed as a
// whole) and extra assets. CompilerID is the human-readable label for the
// compiler generation; CompilerDirSHA256 remains the exact byte-level pin.
type Toolchain struct {
	Mode string `toml:"mode" json:"mode"`
	// Runner is how a compiler program is started: "native" (the default when
	// empty) or "wine" for a Windows compiler on a Linux node.
	Runner            string   `toml:"runner,omitempty" json:"runner,omitempty"`
	CompilerID        string   `toml:"compiler_id" json:"compiler_id"`
	CompilerDir       string   `toml:"compiler_dir" json:"compiler_dir"`
	CompilerDirSHA256 string   `toml:"compiler_dir_sha256" json:"compiler_dir_sha256"`
	ExtraAssets       []string `toml:"extra_assets" json:"extra_assets"`
}

// Target describes the executable a project matches, for projects whose unit of
// work is one function of a PE file and not a whole ROM. It is used instead of
// ROM: exactly one of the two must be present. The file itself is never bundled.
type Target struct {
	Kind   string   `toml:"kind" json:"kind"`
	Name   string   `toml:"name" json:"name"`
	Hashes []string `toml:"sha256" json:"sha256"`
}

// AcceptedHashes returns a copy of the declared known-good hashes.
func (t Target) AcceptedHashes() []string {
	return append([]string(nil), t.Hashes...)
}

// Agent declares how agents are supported for the project. A nil Agent means
// the defaults: the coordinator builds and serves an MCP kit and suggests it.
type Agent struct {
	// MCP is "suggested" (the default) or "off". It is never required: a plain
	// HTTPS client can do everything an MCP client can.
	MCP string `toml:"mcp" json:"mcp"`
}

// Landing declares how the project's landings present themselves on the forge.
type Landing struct {
	// PRLabels are put on every pull request a landing opens, for example a version label and a type/* label. They
	// must be defined in the project's repository on the forge. A real landing refuses to run without at least one.
	PRLabels []string `toml:"pr_labels,omitempty" json:"pr_labels,omitempty"`
}

// Assets points at the project's pinned asset manifest.
type Assets struct {
	Manifest string `toml:"manifest" json:"manifest"`
}

// Build declares the build, verification and match gate commands.
type Build struct {
	Command       string `toml:"command" json:"command"`
	VerifyCommand string `toml:"verify_command" json:"verify_command"`
	MatchGate     string `toml:"match_gate" json:"match_gate"`
}

// Work declares the deterministic generators and sharding parameters.
type Work struct {
	Generators []string `toml:"generators" json:"generators"`
	ShardCount int      `toml:"shard_count" json:"shard_count"`
	Salt       string   `toml:"salt" json:"salt"`
	// Functions names a pinned list of functions (one job each) in the
	// .reddington folder, and FunctionsSHA256 pins its bytes. Both or neither.
	Functions       string `toml:"functions,omitempty" json:"functions,omitempty"`
	FunctionsSHA256 string `toml:"functions_sha256,omitempty" json:"functions_sha256,omitempty"`
	// Open names a pinned list of OPEN functions (an address and a gap, no size) in the .reddington folder, and OpenSHA256
	// pins its bytes. Both or neither. An open function declares its size in its source header.
	Open       string `toml:"open,omitempty" json:"open,omitempty"`
	OpenSHA256 string `toml:"open_sha256,omitempty" json:"open_sha256,omitempty"`
	// Symbols names a pinned symbol map (public names and addresses, never bytes) in the .reddington folder, and
	// SymbolsSHA256 pins its bytes. Both or neither. The gate uses it to resolve calls and globals that carry a name.
	Symbols       string `toml:"symbols,omitempty" json:"symbols,omitempty"`
	SymbolsSHA256 string `toml:"symbols_sha256,omitempty" json:"symbols_sha256,omitempty"`
}

// Config is the full validated configuration shape.
type Config struct {
	Project   Project   `toml:"project" json:"project"`
	ROM       ROM       `toml:"rom" json:"rom"`
	Target    *Target   `toml:"target,omitempty" json:"target,omitempty"`
	Server    Server    `toml:"server" json:"server"`
	Toolchain Toolchain `toml:"toolchain" json:"toolchain"`
	Assets    Assets    `toml:"assets" json:"assets"`
	Build     Build     `toml:"build" json:"build"`
	Work      Work      `toml:"work" json:"work"`
	Agent     *Agent    `toml:"agent,omitempty" json:"agent,omitempty"`
	Landing   *Landing  `toml:"landing,omitempty" json:"landing,omitempty"`

	// allowHTTP is the option the config was read with (see Options). It is not part of the document: it is never
	// encoded, so it cannot change the hash.
	allowHTTP bool
}

// Implemented by the config leg in parse.go / validate.go / hash.go.
func Parse(data []byte) (*Config, error)   { return parseConfig(data) }
func Load(path string) (*Config, error)    { return loadConfig(path) }
func Validate(c *Config) error             { return validateConfig(c) }
func Canonical(c *Config) ([]byte, error)  { return canonicalBytes(c) }
func ConfigHash(c *Config) (string, error) { return configHash(c) }
func ProjectID(c *Config) (string, error)  { return projectID(c) }
