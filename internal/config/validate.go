package config

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Allowed values are kept here as the single source of truth for the validator,
// the documentation and the fixtures.
const (
	ModeLocal        = "local"
	ModeServerVerify = "server-verify"

	MatchGateROM       = "rom-sha1"
	MatchGateServer    = "server"
	MatchGateFuncBytes = "func-bytes"

	TargetKindPEExe = "pe-exe"
	// TargetKindNEExe is a 16-bit Windows program (the New Executable format).
	TargetKindNEExe = "ne-exe"

	RunnerNative = "native"
	RunnerWine   = "wine"

	MCPSuggested = "suggested"
	MCPOff       = "off"
)

var (
	AllowedToolchainModes = []string{ModeLocal, ModeServerVerify}
	AllowedMatchGates     = []string{MatchGateROM, MatchGateServer, MatchGateFuncBytes}
	AllowedRunners        = []string{RunnerNative, RunnerWine}
	AllowedTargetKinds    = []string{TargetKindPEExe, TargetKindNEExe}
	AllowedAgentMCP       = []string{MCPSuggested, MCPOff}
	// Implemented generators. Each entry must have a bh.NewGenerator profile
	// and an end-to-end proof in internal/e2e before it is added here.
	// solve:pool and solve:auto are deliberately absent: see docs/GENERATORS.md.
	AllowedGenerators = []string{
		"permute",
		"flags",  // x86 switch sets: internal/adapters/x86/flagsgen, scored by the func-bytes gate
		"author", // x86: one candidate, the source an agent wrote for a function; scored by the func-bytes gate
		"seeds",  // x86: the readers' source files for an open function's code (internal/adapters/x86/seedgen)
		"solve:regs",
		"solve:types",
		"solve:addr",
		"solve:rodata",
		"solve:literals",
		"solve:loops",
		"solve:model",
		"solve:args",
	}
)

// FuncBytesGenerators are the generators a func-bytes project may declare: the ones whose candidates are confined to one
// function's declared source. The tree-wide generators (permute and the solve kinds) are for ROM projects.
var FuncBytesGenerators = []string{"flags", "author", "seeds"}

var (
	hex40Re = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	hexRe   = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	slugRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

func validateConfig(c *Config) error {
	if c == nil {
		return fmt.Errorf("config: nil config")
	}
	if err := validateProject(c.Project); err != nil {
		return err
	}
	if err := validateROMOrTarget(c); err != nil {
		return err
	}
	if err := validateServer(c.Server, c.allowHTTP); err != nil {
		return err
	}
	if err := validateToolchain(c.Toolchain); err != nil {
		return err
	}
	if err := validateAssets(c.Assets); err != nil {
		return err
	}
	if err := validateBuild(c.Build); err != nil {
		return err
	}
	if err := validateWork(c.Work); err != nil {
		return err
	}
	if err := validateAgent(c.Agent); err != nil {
		return err
	}
	if err := validateLanding(c.Landing); err != nil {
		return err
	}
	return validateGateConsistency(c)
}

// validateROMOrTarget requires exactly one of [rom] and [target].
func validateROMOrTarget(c *Config) error {
	romSet := c.ROM.Name != "" || len(c.ROM.Hashes) > 0
	if c.Target == nil {
		if !romSet && c.Build.MatchGate == MatchGateFuncBytes {
			return fmt.Errorf("build.match_gate: %q needs a [target] table", MatchGateFuncBytes)
		}
		return validateROM(c.ROM)
	}
	if romSet {
		return fmt.Errorf("target: [rom] and [target] are mutually exclusive, declare one")
	}
	return validateTarget(*c.Target)
}

func validateTarget(t Target) error {
	if !containsString(AllowedTargetKinds, t.Kind) {
		return fmt.Errorf("target.kind: %q must be one of %v", t.Kind, AllowedTargetKinds)
	}
	if t.Name == "" || hasPathSeparator(t.Name) || strings.Contains(t.Name, "..") {
		return fmt.Errorf("target.name: %q must be a bare filename", t.Name)
	}
	if len(t.Hashes) == 0 {
		return fmt.Errorf("target.sha256: at least one known-good hash is required")
	}
	seen := make(map[string]bool, len(t.Hashes))
	for _, h := range t.Hashes {
		if !hex64Re.MatchString(h) {
			return fmt.Errorf("target.sha256: %q must be 64 hex characters", h)
		}
		if seen[h] {
			return fmt.Errorf("target.sha256: duplicate hash %q", h)
		}
		seen[h] = true
	}
	return nil
}

func validateAgent(a *Agent) error {
	if a == nil {
		return nil
	}
	if !containsString(AllowedAgentMCP, a.MCP) {
		return fmt.Errorf("agent.mcp: %q must be one of %v", a.MCP, AllowedAgentMCP)
	}
	return nil
}

// maxPRLabels and maxPRLabelLength bound landing.pr_labels.
const (
	maxPRLabels      = 16
	maxPRLabelLength = 100
)

// validateLanding checks the label names: each is a plain name without surrounding white space or control characters, and
// no two differ only in case (GitHub does not tell them apart).
func validateLanding(l *Landing) error {
	if l == nil {
		return nil
	}
	if len(l.PRLabels) == 0 {
		return fmt.Errorf("landing.pr_labels: at least one label is required when [landing] is declared")
	}
	if len(l.PRLabels) > maxPRLabels {
		return fmt.Errorf("landing.pr_labels: at most %d labels", maxPRLabels)
	}
	seen := make(map[string]bool, len(l.PRLabels))
	for _, name := range l.PRLabels {
		if name == "" || strings.TrimSpace(name) != name || len(name) > maxPRLabelLength {
			return fmt.Errorf("landing.pr_labels: %q must be 1 to %d characters with no surrounding white space", name, maxPRLabelLength)
		}
		for _, r := range name {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("landing.pr_labels: a label holds a control character")
			}
		}
		key := strings.ToLower(name)
		if seen[key] {
			return fmt.Errorf("landing.pr_labels: duplicate label %q", name)
		}
		seen[key] = true
	}
	return nil
}

// validateGateConsistency ties the match gate to the kind of target: a function
// gate needs a PE target and a pinned function list, and the ROM gates need a ROM.
func validateGateConsistency(c *Config) error {
	funcGate := c.Build.MatchGate == MatchGateFuncBytes
	if funcGate && c.Target == nil {
		return fmt.Errorf("build.match_gate: %q needs a [target] table", MatchGateFuncBytes)
	}
	if !funcGate && c.Target != nil {
		return fmt.Errorf("build.match_gate: a [target] table needs match_gate %q", MatchGateFuncBytes)
	}
	if funcGate && c.Work.Functions == "" {
		return fmt.Errorf("work.functions: %q needs a pinned function list", MatchGateFuncBytes)
	}
	if funcGate {
		for _, g := range c.Work.Generators {
			if !containsString(FuncBytesGenerators, g) {
				return fmt.Errorf("work.generators: %q cannot be used with match_gate %q: it rewrites files of the whole tree, "+
					"but the gate compares only the function's own source, so its candidates would score a match without "+
					"changing that source; a func-bytes project may declare only %v", g, MatchGateFuncBytes, FuncBytesGenerators)
			}
		}
	}
	return nil
}

func validateProject(p Project) error {
	if !slugRe.MatchString(p.ID) {
		return fmt.Errorf("project.id: %q is not a URL-safe slug", p.ID)
	}
	if err := requireHTTPS("project.repo", p.Repo); err != nil {
		return err
	}
	if !hex40Re.MatchString(p.BaseCommit) && !hex64Re.MatchString(p.BaseCommit) {
		return fmt.Errorf("project.base_commit: %q must be 40 or 64 hex characters", p.BaseCommit)
	}
	return nil
}

func validateROM(r ROM) error {
	if hasPathSeparator(r.Name) {
		return fmt.Errorf("rom.name: %q must be a bare filename, no path separator", r.Name)
	}
	if len(r.Hashes) == 0 {
		return fmt.Errorf("rom.sha256: at least one known-good hash is required")
	}
	seen := make(map[string]bool, len(r.Hashes))
	for _, h := range r.Hashes {
		if !hex64Re.MatchString(h) {
			return fmt.Errorf("rom.sha256: %q must be 64 hex characters", h)
		}
		if seen[h] {
			return fmt.Errorf("rom.sha256: duplicate hash %q", h)
		}
		seen[h] = true
	}
	return nil
}

func validateServer(s Server, allowHTTP bool) error {
	if err := requireServerURL("server.url", s.URL, allowHTTP); err != nil {
		return err
	}
	if s.PublicKey == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(s.PublicKey)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s.PublicKey)
	}
	if err != nil {
		return fmt.Errorf("server.public_key: not valid base64: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("server.public_key: decoded to %d bytes, want 32", len(raw))
	}
	return nil
}

func validateToolchain(t Toolchain) error {
	if !containsString(AllowedToolchainModes, t.Mode) {
		return fmt.Errorf("toolchain.mode: %q must be one of %v", t.Mode, AllowedToolchainModes)
	}
	if t.Runner != "" && !containsString(AllowedRunners, t.Runner) {
		return fmt.Errorf("toolchain.runner: %q must be one of %v", t.Runner, AllowedRunners)
	}
	if isAbsolutePath(t.CompilerDir) || hasParentSegment(t.CompilerDir) {
		return fmt.Errorf("toolchain.compiler_dir: %q must be relative and contain no '..'", t.CompilerDir)
	}
	if !hex64Re.MatchString(t.CompilerDirSHA256) {
		return fmt.Errorf("toolchain.compiler_dir_sha256: %q must be 64 hex characters", t.CompilerDirSHA256)
	}
	for _, asset := range t.ExtraAssets {
		if hasPathSeparator(asset) || strings.Contains(asset, "..") {
			return fmt.Errorf("toolchain.extra_assets: %q must be a bare name with no '..'", asset)
		}
	}
	return nil
}

func validateAssets(a Assets) error {
	if hasPathSeparator(a.Manifest) {
		return fmt.Errorf("assets.manifest: %q must be a bare filename, no path separator", a.Manifest)
	}
	return nil
}

func validateBuild(b Build) error {
	if b.Command == "" {
		return fmt.Errorf("build.command: must not be empty")
	}
	if b.VerifyCommand == "" {
		return fmt.Errorf("build.verify_command: must not be empty")
	}
	if !containsString(AllowedMatchGates, b.MatchGate) {
		return fmt.Errorf("build.match_gate: %q must be one of %v", b.MatchGate, AllowedMatchGates)
	}
	return nil
}

func validateWork(w Work) error {
	if len(w.Generators) == 0 {
		return fmt.Errorf("work.generators: must not be empty")
	}
	for _, g := range w.Generators {
		if !containsString(AllowedGenerators, g) {
			return fmt.Errorf("work.generators: %q is not in the allowlist %v", g, AllowedGenerators)
		}
	}
	if w.ShardCount <= 0 {
		return fmt.Errorf("work.shard_count: %d must be greater than zero", w.ShardCount)
	}
	if !hexRe.MatchString(w.Salt) {
		return fmt.Errorf("work.salt: %q must be hex", w.Salt)
	}
	if (w.Functions == "") != (w.FunctionsSHA256 == "") {
		return fmt.Errorf("work.functions and work.functions_sha256: declare both or neither")
	}
	if w.Functions != "" {
		if hasPathSeparator(w.Functions) || strings.Contains(w.Functions, "..") {
			return fmt.Errorf("work.functions: %q must be a bare filename", w.Functions)
		}
		if !hex64Re.MatchString(w.FunctionsSHA256) {
			return fmt.Errorf("work.functions_sha256: %q must be 64 hex characters", w.FunctionsSHA256)
		}
	}
	if (w.Open == "") != (w.OpenSHA256 == "") {
		return fmt.Errorf("work.open and work.open_sha256: declare both or neither")
	}
	if w.Open != "" {
		if hasPathSeparator(w.Open) || strings.Contains(w.Open, "..") {
			return fmt.Errorf("work.open: %q must be a bare filename", w.Open)
		}
		if !hex64Re.MatchString(w.OpenSHA256) {
			return fmt.Errorf("work.open_sha256: %q must be 64 hex characters", w.OpenSHA256)
		}
	}
	if (w.Symbols == "") != (w.SymbolsSHA256 == "") {
		return fmt.Errorf("work.symbols and work.symbols_sha256: declare both or neither")
	}
	if w.Symbols != "" {
		if hasPathSeparator(w.Symbols) || strings.Contains(w.Symbols, "..") {
			return fmt.Errorf("work.symbols: %q must be a bare filename", w.Symbols)
		}
		if !hex64Re.MatchString(w.SymbolsSHA256) {
			return fmt.Errorf("work.symbols_sha256: %q must be 64 hex characters", w.SymbolsSHA256)
		}
	}
	return nil
}

func requireHTTPS(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: invalid URL: %w", field, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("%s: %q must be an https URL with a host", field, raw)
	}
	return nil
}

func hasPathSeparator(s string) bool { return strings.ContainsAny(s, `/\`) }

func isAbsolutePath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		return true
	}
	if len(s) >= 2 && isASCIILetter(s[0]) && s[1] == ':' {
		return true
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasParentSegment(s string) bool {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' })
	for _, p := range parts {
		if p == ".." {
			return true
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
