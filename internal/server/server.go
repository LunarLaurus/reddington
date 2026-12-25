package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"reddington/internal/config"
	"reddington/internal/platform"
	"reddington/internal/projectcheck"
	"reddington/internal/protocol"
)

// Server is the in-memory control plane. Every field is guarded by mu; the
// authoritative ledger is mirrored to disk after each mutating operation.
type Server struct {
	mu sync.RWMutex

	cfg        Config
	signer     Signer
	now        func() time.Time
	stateDir   string
	ledgerPath string
	kit        KitSource
	functions  FunctionSource
	// contributors are the connected agents, by server-assigned id; connections are the pending device-code requests.
	contributors map[string]Contributor
	connections  *connections
	// leaseOwners maps a lease id to the contributor it was issued to, so a result or a giveup for it can be tied to that contributor.
	leaseOwners map[string]string

	// git is set by WithGit. With it, bases holds the base state of each registration and persistedBases mirrors basePath;
	// onBase is told when a base moves. Without it all three stay empty and the registered base_commit is served.
	git            *GitOptions
	basePath       string
	persistedBases map[registrationKey]string
	bases          map[registrationKey]*projectBase
	onBase         func(projectID, configHash string, lists projectcheck.Lists) error

	registrations map[registrationKey]Registration
	leases        map[string]protocol.Lease
	nextShard     map[string]int
	seenRows      map[string]bool
	counts        map[registrationKey]*projectCounters
	events        []protocol.LedgerEvent
}

type projectCounters struct {
	projectID    string
	configHash   string
	jobsLeased   int
	rowsAccepted int
	matches      int
	buildErrors  int
}

// Option customises construction; tests inject in-memory signers and clocks.
type Option func(*Server)

// WithSigner replaces disk-backed key loading with an in-memory signer.
func WithSigner(s Signer) Option {
	return func(srv *Server) { srv.signer = s }
}

// WithClock replaces time.Now, allowing deterministic expiry tests.
func WithClock(fn func() time.Time) Option {
	return func(srv *Server) { srv.now = fn }
}

// New builds a Server, resolves the state directory and signing key, and
// registers every project declared in cfg.
func New(cfg Config, opts ...Option) (*Server, error) {
	if err := validateListenAddress(cfg.ListenAddress, cfg.ReservedPorts); err != nil {
		return nil, err
	}
	stateDir := cfg.StateDir
	if stateDir == "" {
		dir, err := platform.StateDir(platform.AppName)
		if err != nil {
			return nil, fmt.Errorf("resolve state dir: %w", err)
		}
		stateDir = dir
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return nil, fmt.Errorf("create state dir %q: %w", stateDir, err)
	}

	srv := &Server{
		cfg:           cfg,
		now:           time.Now,
		stateDir:      stateDir,
		connections:   newConnections(),
		leaseOwners:   map[string]string{},
		ledgerPath:    filepath.Join(stateDir, "ledger.jsonl"),
		basePath:      filepath.Join(stateDir, baseFileName),
		bases:         make(map[registrationKey]*projectBase),
		registrations: make(map[registrationKey]Registration),
		leases:        make(map[string]protocol.Lease),
		nextShard:     make(map[string]int),
		seenRows:      make(map[string]bool),
		counts:        make(map[registrationKey]*projectCounters),
	}
	for _, opt := range opts {
		opt(srv)
	}
	if srv.signer == nil {
		keyPath := cfg.SigningKeyPath
		if keyPath == "" {
			keyPath = filepath.Join(stateDir, "signing.key")
		}
		signer, err := LoadOrCreateSigner(keyPath)
		if err != nil {
			return nil, err
		}
		srv.signer = signer
	}

	events, err := loadLedger(srv.ledgerPath)
	if err != nil {
		return nil, err
	}
	srv.events = events
	if err := srv.loadContributors(); err != nil {
		return nil, err
	}
	srv.persistedBases = map[registrationKey]string{}
	if srv.git != nil {
		if srv.persistedBases, err = loadBaseFile(srv.basePath); err != nil {
			return nil, err
		}
	}

	for _, pc := range cfg.Projects {
		pub, err := base64.StdEncoding.DecodeString(pc.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("project %q public key: %w", pc.ProjectID, err)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("project %q public key must be %d bytes", pc.ProjectID, ed25519.PublicKeySize)
		}
		var verifierKey ed25519.PublicKey
		if pc.VerifierPublicKey != "" {
			vk, err := base64.StdEncoding.DecodeString(pc.VerifierPublicKey)
			if err != nil || len(vk) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("project %q verifier public key must be base64 of %d bytes", pc.ProjectID, ed25519.PublicKeySize)
			}
			verifierKey = ed25519.PublicKey(vk)
		}
		hostCfg, folderLists, err := hostConfigOf(pc, cfg.AllowHTTP, srv.git == nil)
		if err != nil {
			return nil, fmt.Errorf("project %q: %w", pc.ProjectID, err)
		}
		var labels []string
		if hostCfg != nil && hostCfg.Landing != nil {
			labels = slices.Clone(hostCfg.Landing.PRLabels)
		}
		reg := Registration{
			PRLabels:               labels,
			ProjectID:              pc.ProjectID,
			ConfigHash:             pc.ConfigHash,
			HashVersion:            pc.HashVersion,
			Repo:                   pc.Repo,
			BaseCommit:             pc.BaseCommit,
			CompilerID:             pc.CompilerID,
			PublicKey:              ed25519.PublicKey(pub),
			VerifierKey:            verifierKey,
			RequireContributorKeys: pc.RequireContributorKeys,
			ShardCount:             DefaultShardCount,
			GeneratorVersions:      map[string]string{},
		}
		if srv.git == nil {
			// Without the clone the manifest serves the digests of the lists in the folder of config_path.
			h := hashesOf(folderLists)
			reg.FunctionsSHA256, reg.OpenSHA256, reg.SymbolsSHA256 = h.functions, h.open, h.symbols
		}
		if err := srv.RegisterFull(reg); err != nil {
			return nil, fmt.Errorf("project %q: %w", pc.ProjectID, err)
		}
		if srv.git != nil {
			if err := srv.initBase(context.Background(), pc, reg, hostCfg); err != nil {
				return nil, fmt.Errorf("project %q: %w", pc.ProjectID, err)
			}
		}
	}
	return srv, nil
}

// hostConfigOf checks the host copy of a project's config (config_path) and returns it. A project with no config_path has
// no files to check and returns nil. The config must pass projectcheck, hash to the registered config_hash (hash version 2:
// the identity fields only) and name the registered project_id, so the file is the one the registration is for. The labels
// are not part of that hash: they are read from the file as it is when the server starts.
//
// With lists true (the coordinator keeps no clone) the folder of config_path must also hold the lists the config names, and
// they must parse, as the project's CI requires (reddington-config-check project); their text is returned, and the manifest
// serves their digests. With lists false the lists are the clone's business (see projectBase.listsAt) and only the config
// file is checked here.
func hostConfigOf(pc ProjectConfig, allowHTTP, lists bool) (*config.Config, projectcheck.Lists, error) {
	if pc.ConfigPath == "" {
		return nil, projectcheck.Lists{}, nil
	}
	opts := config.Options{AllowHTTP: allowHTTP}
	var cfg *config.Config
	var read projectcheck.Lists
	var err error
	if lists {
		cfg, read, err = projectcheck.ConfigLists(pc.ConfigPath, opts)
	} else {
		cfg, err = projectcheck.ConfigOnly(pc.ConfigPath, opts)
	}
	if err != nil {
		return nil, projectcheck.Lists{}, fmt.Errorf("config_path: %w", err)
	}
	if cfg.Project.ID != pc.ProjectID {
		return nil, projectcheck.Lists{}, fmt.Errorf("config_path: the file names project %q, but the project is registered as %q",
			cfg.Project.ID, pc.ProjectID)
	}
	hash, err := config.ConfigHash(cfg)
	if err != nil {
		return nil, projectcheck.Lists{}, fmt.Errorf("config_path: %w", err)
	}
	if !strings.EqualFold(hash, pc.ConfigHash) {
		return nil, projectcheck.Lists{}, errors.New("config_path: the file does not hash to config_hash")
	}
	return cfg, read, nil
}

func loadLedger(path string) ([]protocol.LedgerEvent, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is the ledger lives in the operator's configured state directory
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read ledger %q: %w", path, err)
	}
	var events []protocol.LedgerEvent
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var ev protocol.LedgerEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("parse ledger line in %q: %w", path, err)
		}
		events = append(events, ev)
	}
	return events, nil
}

// persistLocked writes the whole authoritative ledger atomically. Callers must
// hold s.mu for writing.
func (s *Server) persistLocked() error {
	var buf bytes.Buffer
	for _, ev := range s.events {
		line, err := canonicalJSON(ev)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := platform.WriteFileAtomic(s.ledgerPath, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("persist ledger: %w", err)
	}
	return nil
}

func (s *Server) appendEventLocked(kind string, reg Registration, jobKey, generator, contributor, detail string) {
	s.events = append(s.events, protocol.LedgerEvent{
		TSUnix:        s.now().Unix(),
		Kind:          kind,
		ProjectID:     reg.ProjectID,
		ConfigHash:    reg.ConfigHash,
		HashVersion:   reg.HashVersion,
		JobKey:        jobKey,
		Generator:     generator,
		ContributorID: contributor,
		CompilerID:    reg.CompilerID,
		Detail:        detail,
	})
}

func (s *Server) countersLocked(reg Registration) *projectCounters {
	key := reg.key()
	c, ok := s.counts[key]
	if !ok {
		c = &projectCounters{projectID: reg.ProjectID, configHash: reg.ConfigHash}
		s.counts[key] = c
	}
	return c
}

// LedgerEvents returns a copy of the ledger events of one project, in order. An empty project id returns every event.
func (s *Server) LedgerEvents(project string) []protocol.LedgerEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []protocol.LedgerEvent
	for _, ev := range s.events {
		if project == "" || ev.ProjectID == project {
			out = append(out, ev)
		}
	}
	return out
}

// Signer exposes the public signing key to the CLI and integration layer.
func (s *Server) Signer() Signer { return s.signer }

// LeaseTTL returns the configured lease lifetime.
func (s *Server) LeaseTTL() time.Duration {
	seconds := s.cfg.LeaseTTLSeconds
	if seconds <= 0 {
		seconds = DefaultLeaseTTLSeconds
	}
	return time.Duration(seconds) * time.Second
}
