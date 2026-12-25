package kit

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/config"
	"reddington/internal/projectcheck"
	"reddington/internal/protocol"
)

// Ledger is where a Source reads the work done: the events of one project, in order.
type Ledger interface {
	LedgerEvents(project string) []protocol.LedgerEvent
}

// Source builds the agent kit of each project it knows from the project's config and the ledger. It keeps no counts of its
// own: every call to Page reads the ledger again, so the version moves with the work done and never drifts from it.
type Source struct {
	// Now is the clock; nil means time.Now. ClaimTTL is how long a claim waits for the verifier (DefaultClaimTTL when zero) and
	// LeaseTTL how long a lease counts as a claim on a function (DefaultLeaseTTL when zero).
	Now      func() time.Time
	ClaimTTL time.Duration
	LeaseTTL time.Duration
	// AllowHTTP accepts a project config whose server.url is a plain http URL on a private network.
	AllowHTTP bool

	mu       sync.RWMutex
	ledger   Ledger
	projects map[string]*project
}

// project is one project the source serves: its validated config and the sizes in its pinned function list.
type project struct {
	cfg     *config.Config
	hash    string
	hasList bool
	sizes   map[string]int
	gaps    map[string]int // the gap of each open function: the most its declared size can be
	list    []gate.Function
	// open lists the open functions (an address and a gap, no size) of a project that pins such a list.
	open    []gate.Function
	openSet map[string]bool
	hasOpen bool
}

// NewSource returns a source that reads the ledger. The ledger may be nil for now and set later with SetLedger; until then
// every project shows no work done.
func NewSource(ledger Ledger) *Source {
	return &Source{ledger: ledger, projects: map[string]*project{}}
}

// SetLedger sets or replaces the ledger the source reads.
func (s *Source) SetLedger(ledger Ledger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ledger = ledger
}

// Add loads the project's config from configPath and serves its kit under projectID, the id the project is REGISTERED with
// (the server, the ledger and the agents use that id), after checking that it is the id written in the config as
// [project] id and that the config's hash is wantHash, the hash the project was registered with. When the config names a
// function list, the list is read from the same folder and its SHA-256 must match the config's pin. Anything wrong is an
// error and the project is not served.
func (s *Source) Add(projectID, configPath, wantHash string) error {
	cfg, err := config.LoadWith(configPath, config.Options{AllowHTTP: s.AllowHTTP})
	if err != nil {
		return fmt.Errorf("kit: load %s: %w", configPath, err)
	}
	if cfg.Project.ID != projectID {
		return fmt.Errorf("kit: %s names project %q, but the project is registered as %q", configPath, cfg.Project.ID, projectID)
	}
	hash, err := config.ConfigHash(cfg)
	if err != nil {
		return fmt.Errorf("kit: hash %s: %w", configPath, err)
	}
	if !strings.EqualFold(hash, wantHash) {
		return fmt.Errorf("kit: %s has config hash %s, but the project is registered with hash %s", configPath, hash, wantHash)
	}
	var lists projectcheck.Lists
	if cfg.Work.Functions != "" {
		raw, err := gate.ReadPinned(filepath.Join(filepath.Dir(configPath), cfg.Work.Functions), cfg.Work.FunctionsSHA256)
		if err != nil {
			return fmt.Errorf("kit: function list: %w", err)
		}
		lists.Functions = raw
	}
	if cfg.Work.Open != "" {
		raw, err := gate.ReadPinned(filepath.Join(filepath.Dir(configPath), cfg.Work.Open), cfg.Work.OpenSHA256)
		if err != nil {
			return fmt.Errorf("kit: open list: function list: %w", err)
		}
		lists.Open = raw
	}
	return s.install(projectID, cfg, hash, lists)
}

// AddLists serves the project like Add, with the lists given as text instead of read from the config's folder. The caller has
// already read them (projectcheck.ReadLists); this method parses them and checks no pin. The config at configPath is still loaded and must be the registered one.
func (s *Source) AddLists(projectID, configPath, wantHash string, lists projectcheck.Lists) error {
	cfg, err := config.LoadWith(configPath, config.Options{AllowHTTP: s.AllowHTTP})
	if err != nil {
		return fmt.Errorf("kit: load %s: %w", configPath, err)
	}
	if cfg.Project.ID != projectID {
		return fmt.Errorf("kit: %s names project %q, but the project is registered as %q", configPath, cfg.Project.ID, projectID)
	}
	hash, err := config.ConfigHash(cfg)
	if err != nil {
		return fmt.Errorf("kit: hash %s: %w", configPath, err)
	}
	if !strings.EqualFold(hash, wantHash) {
		return fmt.Errorf("kit: %s has config hash %s, but the project is registered with hash %s", configPath, hash, wantHash)
	}
	return s.install(projectID, cfg, hash, lists)
}

// SetLists replaces the lists of a project already added, for example after the coordinator's base commit moved. The old
// lists stay in place when the new ones do not parse or the project is unknown.
func (s *Source) SetLists(projectID string, lists projectcheck.Lists) error {
	s.mu.RLock()
	old, ok := s.projects[projectID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("kit: project %q is not served", projectID)
	}
	return s.install(projectID, old.cfg, old.hash, lists)
}

// install parses the lists and makes them the project's. A list that is nil is not named.
func (s *Source) install(projectID string, cfg *config.Config, hash string, lists projectcheck.Lists) error {
	p := &project{cfg: cfg, hash: hash, sizes: map[string]int{}}
	if lists.Functions != nil {
		list, err := gate.ParseFunctions(lists.Functions)
		if err != nil {
			return fmt.Errorf("kit: %w", err)
		}
		p.hasList = true
		p.list = list
		for _, fn := range list {
			p.sizes[fn.Name] = fn.Size
		}
	}
	if lists.Open != nil {
		open, err := gate.ParseFunctions(lists.Open)
		if err != nil {
			return fmt.Errorf("kit: open list: %w", err)
		}
		p.hasOpen, p.open, p.openSet = true, open, map[string]bool{}
		p.gaps = map[string]int{}
		for _, fn := range open {
			p.openSet[fn.Name] = true
			p.gaps[fn.Name] = fn.Gap
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.projects[projectID] = p
	return nil
}

// Page implements the server's KitSource: the page and its version for a project, or false when it is not served.
func (s *Source) Page(projectID string) (page, version string, ok bool) {
	s.mu.RLock()
	p, found := s.projects[projectID]
	ledger := s.ledger
	s.mu.RUnlock()
	if !found {
		return "", "", false
	}
	k := Build(p.cfg, s.stats(p, ledger, projectID))
	return k.AgentsMD, k.Version, true
}

// stats counts, in this project generation: the distinct functions the trusted verifier confirmed (matched), and those with
// a claim of a match that has not lapsed (claimed). Only the verifier closes a function, so Open is the list size minus the
// matched ones. With a function list a function the list does not know counts for nothing; without one, every named function
// counts and no bytes are known.
func (s *Source) stats(p *project, ledger Ledger, projectID string) Stats {
	fe := p.functionEvents(ledger, projectID)
	now := s.now()
	var st Stats
	verifiedOpen := 0
	for fn := range fe.verified {
		if p.knows(fn) {
			st.Matched++
			st.MatchedBytes += p.confirmedSize(fn, fe.verifiedSize[fn])
			if p.openSet[fn] {
				verifiedOpen++
			}
		}
	}
	for fn := range fe.claimedAt {
		if p.knows(fn) && !fe.verified[fn] && s.claimLive(fe.claimedAt[fn], now) {
			st.Claimed++
		}
	}
	switch {
	case p.hasOpen:
		st.Open = len(p.openSet) - verifiedOpen
	case p.hasList:
		st.Open = len(p.sizes) - st.Matched
	}
	return st
}

// confirmedSize is the number of bytes a confirmed function counts for: its size in the list, or for an open function the
// size the verifier declared, believed only when it lies inside the function's gap.
func (p *project) confirmedSize(fn string, declared int) int {
	if n := p.sizes[fn]; n > 0 {
		return n
	}
	if gap := p.gaps[fn]; declared > 0 && declared <= gap {
		return declared
	}
	return 0
}

// knows reports whether the project's lists name the function. A project with no list at all knows every function.
func (p *project) knows(fn string) bool {
	if _, ok := p.sizes[fn]; ok || p.openSet[fn] {
		return true
	}
	return !p.hasList && !p.hasOpen
}

// DefaultClaimTTL is how long a claim of a match waits for the trusted verifier before the function is open again.
const DefaultClaimTTL = 72 * time.Hour

// DefaultLeaseTTL is how long a lease counts as a live claim on a function when the source is not told the server's value.
const DefaultLeaseTTL = 5 * time.Minute

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Source) claimLive(at int64, now time.Time) bool {
	ttl := s.ClaimTTL
	if ttl <= 0 {
		ttl = DefaultClaimTTL
	}
	return now.Before(time.Unix(at, 0).Add(ttl))
}

func (s *Source) leaseLive(at int64, now time.Time) bool {
	ttl := s.LeaseTTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	return now.Before(time.Unix(at, 0).Add(ttl))
}
