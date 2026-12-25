package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"reddington/internal/config"
	"reddington/internal/platform"
	"reddington/internal/projectcheck"
	"reddington/internal/protocol"
	"reddington/internal/repoclone"
)

// baseFileName is the file in the state directory that holds the base commit of each registration.
const baseFileName = "bases.json"

// baseEventKind is the ledger event written when a project's base commit changes. Its detail is
// "<old commit> <new commit> <cause>", where the cause is "landing" (a landing reported its merge commit) or "config" (the
// operator set a newer base_commit in the server's config file).
const baseEventKind = "base"

// repoFolder is the folder of a project's repository that holds its lists.
const repoFolder = ".reddington"

// GitOptions turn on the coordinator's own clone of each project's repository: the base commit becomes state of the
// coordinator, the lists are read from the commit with git, and POST /base can move the base. Without them (the default of
// New) the base is the base_commit of the config file, the lists are read from the folder of config_path, and POST /base
// answers 501. The server binary turns them on.
type GitOptions struct {
	// Remote maps a registration's repo URL to the URL git fetches from. Nil means the URL itself. A test points it at a local
	// repository.
	Remote func(repo string) string
	// AllowLocal lets Remote name a file path. Tests only: a registration's own repo must be an https URL (http when the server runs with allow_http).
	AllowLocal bool
	// Timeout bounds one git command. Zero means repoclone.DefaultTimeout.
	Timeout time.Duration
}

// WithGit enables the coordinator's clones and the base state. See GitOptions.
func WithGit(o GitOptions) Option {
	return func(srv *Server) { srv.git = &o }
}

// projectBase is the base state of one registration.
type projectBase struct {
	// advance serialises the moves of the base. Git and the kit are called while it is held, never while Server.mu is.
	advance sync.Mutex
	pc      ProjectConfig
	// host is the host copy of the project's config (config_path); nil when the project names none.
	host  *config.Config
	clone *repoclone.Clone

	// commit, lists and hashes are the current base, the lists at it and their SHA-256 digests. Guarded by Server.mu.
	commit string
	lists  projectcheck.Lists
	hashes listHashes
}

type baseEntry struct {
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	BaseCommit string `json:"base_commit"`
}

type baseFile struct {
	Bases []baseEntry `json:"bases"`
}

// loadBaseFile reads the persisted bases. A missing file is an empty set.
func loadBaseFile(file string) (map[registrationKey]string, error) {
	out := map[registrationKey]string{}
	data, err := os.ReadFile(file) //nolint:gosec // G304: the file lives in the operator's configured state directory
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", file, err)
	}
	var bf baseFile
	if err := json.Unmarshal(data, &bf); err != nil {
		return nil, fmt.Errorf("parse %q: %w", file, err)
	}
	for _, e := range bf.Bases {
		if !projectIDPattern.MatchString(e.ProjectID) || !validHash(e.ConfigHash) || !repoclone.ValidCommit(e.BaseCommit) {
			return nil, fmt.Errorf("%q holds an entry that is not a project id, a config hash and a 40-digit commit", file)
		}
		out[registrationKey{ProjectID: e.ProjectID, ConfigHash: e.ConfigHash}] = e.BaseCommit
	}
	return out, nil
}

// saveBasesLocked writes the persisted bases atomically. Callers hold s.mu for writing.
func (s *Server) saveBasesLocked() error {
	bf := baseFile{Bases: make([]baseEntry, 0, len(s.persistedBases))}
	for k, commit := range s.persistedBases {
		bf.Bases = append(bf.Bases, baseEntry{ProjectID: k.ProjectID, ConfigHash: k.ConfigHash, BaseCommit: commit})
	}
	sort.Slice(bf.Bases, func(i, j int) bool {
		if bf.Bases[i].ProjectID != bf.Bases[j].ProjectID {
			return bf.Bases[i].ProjectID < bf.Bases[j].ProjectID
		}
		return bf.Bases[i].ConfigHash < bf.Bases[j].ConfigHash
	})
	data, err := json.MarshalIndent(bf, "", "  ")
	if err != nil {
		return fmt.Errorf("encode bases: %w", err)
	}
	if err := platform.WriteFileAtomic(s.basePath, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("persist bases: %w", err)
	}
	return nil
}

// hashesLocked are the list digests served with a registration's base: those of the lists at the base in the clone, or
// without the clone the registration's own (from the folder of config_path, read at start). A project with no config_path
// has none. Callers hold s.mu.
func (s *Server) hashesLocked(reg Registration) listHashes {
	if pb, ok := s.bases[reg.key()]; ok {
		return pb.hashes
	}
	return listHashes{functions: reg.FunctionsSHA256, open: reg.OpenSHA256, symbols: reg.SymbolsSHA256}
}

// baseLocked is the base commit served for a registration: the coordinator's state when it manages the base, else the
// registered base_commit. Callers hold s.mu.
func (s *Server) baseLocked(reg Registration) string {
	if pb, ok := s.bases[reg.key()]; ok {
		return pb.commit
	}
	return reg.BaseCommit
}

// cloneDirName names the folder of a registration's clone under the state directory.
func cloneDirName(pc ProjectConfig) string {
	return pc.ProjectID + "-" + strings.ToLower(pc.ConfigHash[:12])
}

// initBase sets up the base state of one registered project at start: the clone, the base to start from, the lists at it. The
// persisted base wins when the config's base_commit is its ancestor (a stale config file); the config's wins when the persisted
// base is its ancestor (the operator moved it forward, which is a base change and is written to the ledger); a pair that is not
// in one line of history stops the start.
func (s *Server) initBase(ctx context.Context, pc ProjectConfig, reg Registration, host *config.Config) error {
	cfgBase := strings.ToLower(pc.BaseCommit)
	if !repoclone.ValidCommit(cfgBase) {
		return fmt.Errorf("base_commit %q must be a full 40-digit commit id when the coordinator keeps its own clone", pc.BaseCommit)
	}
	remote := pc.Repo
	if s.git.Remote != nil {
		remote = s.git.Remote(pc.Repo)
	}
	clone, err := repoclone.Open(ctx, filepath.Join(s.stateDir, "repos", cloneDirName(pc)), remote,
		repoclone.Options{AllowLocal: s.git.AllowLocal, AllowHTTP: s.cfg.AllowHTTP, Timeout: s.git.Timeout})
	if err != nil {
		return err
	}
	pb := &projectBase{pc: pc, host: host, clone: clone}

	s.mu.RLock()
	persisted, has := s.persistedBases[reg.key()]
	s.mu.RUnlock()
	need := []string{cfgBase}
	if has {
		need = append(need, persisted)
	}
	if err := ensureCommits(ctx, clone, need...); err != nil {
		return err
	}

	base, changed := cfgBase, false
	switch {
	case !has || persisted == cfgBase:
	default:
		persistedWins, err := clone.IsAncestor(ctx, cfgBase, persisted)
		if err != nil {
			return fmt.Errorf("compare the persisted base with base_commit: %w", err)
		}
		configWins, err := clone.IsAncestor(ctx, persisted, cfgBase)
		if err != nil {
			return fmt.Errorf("compare the persisted base with base_commit: %w", err)
		}
		switch {
		case persistedWins:
			base = persisted
		case configWins:
			changed = true
		default:
			return fmt.Errorf("the persisted base %s and base_commit %s are not in one line of history, so neither can be taken; "+
				"set base_commit to the commit the project should start from after removing %s from the state directory",
				persisted, cfgBase, baseFileName)
		}
	}
	lists, err := pb.listsAt(ctx, base)
	if err != nil {
		return fmt.Errorf("the lists at base %s: %w", base, err)
	}
	pb.commit, pb.lists, pb.hashes = base, lists, hashesOf(lists)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.bases[reg.key()] = pb
	if has && !changed {
		return nil
	}
	s.persistedBases[reg.key()] = base
	if err := s.saveBasesLocked(); err != nil {
		return err
	}
	if changed {
		s.appendEventLocked(baseEventKind, reg, "", "", "", persisted+" "+base+" config")
		return s.persistLocked()
	}
	return nil
}

// ensureCommits makes sure the clone holds every commit, fetching once when one is missing.
func ensureCommits(ctx context.Context, clone *repoclone.Clone, commits ...string) error {
	missing := func() (string, error) {
		for _, c := range commits {
			ok, err := clone.HasCommit(ctx, c)
			if err != nil {
				return "", err
			}
			if !ok {
				return c, nil
			}
		}
		return "", nil
	}
	first, err := missing()
	if err != nil || first == "" {
		return err
	}
	if err := clone.Fetch(ctx); err != nil {
		return fmt.Errorf("the clone does not hold commit %s and fetching the repository failed: %w", first, err)
	}
	if first, err = missing(); err != nil {
		return err
	} else if first != "" {
		return fmt.Errorf("commit %s is not in the project's repository", first)
	}
	return nil
}

// listsAt reads the lists of the project at a commit. The names of the lists come from the host copy of the config; the config
// pins no digest of them, the coordinator computes the hashes itself (see hashesOf). A list the config names must be present at
// the commit and parse. A project with no host config has no kit and no lists.
func (pb *projectBase) listsAt(ctx context.Context, commit string) (projectcheck.Lists, error) {
	if pb.host == nil {
		return projectcheck.Lists{}, nil
	}
	cfg := pb.host
	read := func(name string) ([]byte, error) {
		file := path.Join(repoFolder, name)
		if !strings.HasPrefix(file, repoFolder+"/") {
			return nil, fmt.Errorf("%q is not a file of %s", name, repoFolder)
		}
		return pb.clone.Show(ctx, commit, file)
	}
	return projectcheck.CheckLists(cfg, read)
}

// listHashes are the SHA-256 digests of the lists at a base, served in the manifest. A list that is not there has none.
type listHashes struct{ functions, open, symbols string }

// hashesOf computes the digests of the lists the coordinator read.
func hashesOf(l projectcheck.Lists) listHashes {
	digest := func(raw []byte) string {
		if raw == nil {
			return ""
		}
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	return listHashes{functions: digest(l.Functions), open: digest(l.Open), symbols: digest(l.Symbols)}
}

// BaseLists returns the lists of a project at its current base (present and parsed, not checked against pins), when the coordinator keeps its own
// clone of the project (WithGit). ok is false for any other project.
func (s *Server) BaseLists(projectID, configHash string) (lists projectcheck.Lists, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pb, found := s.bases[registrationKey{ProjectID: projectID, ConfigHash: configHash}]
	if !found {
		return projectcheck.Lists{}, false
	}
	return pb.lists, true
}

// OnBaseChange sets the function the server calls after the base of a project has moved, with the lists at the new base. The
// kit uses it to serve the new lists. It is called without any server lock held.
func (s *Server) OnBaseChange(fn func(projectID, configHash string, lists projectcheck.Lists) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onBase = fn
}

func (s *Server) notifyBase(reg Registration, lists projectcheck.Lists) error {
	s.mu.RLock()
	fn := s.onBase
	s.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(reg.ProjectID, reg.ConfigHash, lists)
}

// BaseRequest is the project's landing telling the coordinator the merge commit of a landing: the claim, signed with the
// project's verifier key.
type BaseRequest struct {
	Claim     protocol.BaseClaim `json:"claim"`
	Signature []byte             `json:"signature"`
}

// BaseResponse says whether the base moved, and what it is now.
type BaseResponse struct {
	Recorded bool   `json:"recorded"`
	Base     string `json:"base"`
}

// baseError is the answer to a refused POST /base: the error code, and for a list that fails its check the reason.
type baseError struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

func writeBaseError(w http.ResponseWriter, status int, code, reason string) {
	writeJSON(w, status, baseError{Error: code, Reason: reason})
}

// reasonText makes an error fit for the reply: one line, no control characters, no path of the state directory, bounded.
func (s *Server) reasonText(err error) string {
	text := strings.ReplaceAll(err.Error(), s.stateDir, "<state>")
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	if len(text) > 500 {
		text = text[:500]
	}
	return text
}

// handleBase moves a project's base commit to the merge commit of a landing. Only the verifier key may sign the claim. The
// coordinator fetches its clone, then requires that the commit is on the repository's default branch (as the remote names it)
// and that the current base is an ancestor of it, and that the lists at the commit are present and parse. Only then does it persist the
// base, write the "base" ledger event and hand the new lists to the kit. Anything else is refused with a reason and changes
// nothing. A commit that is the base already answers recorded false. A refused or failed call may be repeated: nothing it
// does is half done, and a later landing's commit, a descendant of the missed one, moves the base the same way.
func (s *Server) handleBase(w http.ResponseWriter, r *http.Request) {
	var req BaseRequest
	if err := decodeJSON(r, &req); err != nil {
		writeBaseError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	c := req.Claim
	if c.Project == "" || c.Hash == "" || c.Commit == "" {
		writeBaseError(w, http.StatusBadRequest, "missing_parameters", "")
		return
	}
	if !validHash(c.Hash) {
		writeBaseError(w, http.StatusBadRequest, "bad_hash", "")
		return
	}
	if !repoclone.ValidCommit(c.Commit) {
		writeBaseError(w, http.StatusBadRequest, "bad_commit", "")
		return
	}
	key := registrationKey{ProjectID: c.Project, ConfigHash: c.Hash}
	s.mu.RLock()
	reg, ok := s.registrations[key]
	pb := s.bases[key]
	s.mu.RUnlock()
	if !ok {
		writeBaseError(w, http.StatusNotFound, "unregistered_project", "")
		return
	}
	if len(reg.VerifierKey) != ed25519.PublicKeySize {
		writeBaseError(w, http.StatusForbidden, "no_verifier", "")
		return
	}
	payload, err := canonicalJSON(c)
	if err != nil || !ed25519.Verify(reg.VerifierKey, payload, req.Signature) {
		writeBaseError(w, http.StatusUnauthorized, "bad_signature", "")
		return
	}
	if pb == nil {
		writeBaseError(w, http.StatusNotImplemented, "base_unmanaged", "")
		return
	}

	pb.advance.Lock()
	defer pb.advance.Unlock()
	ctx := r.Context()
	s.mu.RLock()
	current, currentLists := pb.commit, pb.lists
	s.mu.RUnlock()
	if c.Commit == current {
		if err := s.notifyBase(reg, currentLists); err != nil {
			writeBaseError(w, http.StatusInternalServerError, "reload_error", "")
			return
		}
		writeJSON(w, http.StatusOK, BaseResponse{Recorded: false, Base: current})
		return
	}

	if err := pb.clone.Fetch(ctx); err != nil {
		writeBaseError(w, http.StatusBadGateway, "git_unavailable", "")
		return
	}
	switch has, err := pb.clone.HasCommit(ctx, c.Commit); {
	case err != nil:
		writeBaseError(w, http.StatusBadGateway, "git_unavailable", "")
		return
	case !has:
		writeBaseError(w, http.StatusUnprocessableEntity, "unknown_commit", "")
		return
	}
	branch, err := pb.clone.DefaultBranch(ctx)
	if err != nil {
		writeBaseError(w, http.StatusBadGateway, "git_unavailable", "")
		return
	}
	switch on, err := pb.clone.OnBranch(ctx, c.Commit, branch); {
	case err != nil:
		writeBaseError(w, http.StatusBadGateway, "git_unavailable", "")
		return
	case !on:
		writeBaseError(w, http.StatusConflict, "not_on_default_branch", "")
		return
	}
	switch descends, err := pb.clone.IsAncestor(ctx, current, c.Commit); {
	case err != nil:
		writeBaseError(w, http.StatusBadGateway, "git_unavailable", "")
		return
	case !descends:
		writeBaseError(w, http.StatusConflict, "not_a_descendant", "")
		return
	}
	lists, err := pb.listsAt(ctx, c.Commit)
	if err != nil {
		writeBaseError(w, http.StatusUnprocessableEntity, "lists_invalid", s.reasonText(err))
		return
	}

	s.mu.Lock()
	previous, had := s.persistedBases[key]
	s.persistedBases[key] = c.Commit
	if err := s.saveBasesLocked(); err != nil {
		s.restoreBaseLocked(key, previous, had)
		s.mu.Unlock()
		writeBaseError(w, http.StatusInternalServerError, "persist_error", "")
		return
	}
	events := len(s.events)
	s.appendEventLocked(baseEventKind, reg, "", "", "", current+" "+c.Commit+" landing")
	if err := s.persistLocked(); err != nil {
		s.events = s.events[:events]
		s.restoreBaseLocked(key, previous, had)
		s.mu.Unlock()
		writeBaseError(w, http.StatusInternalServerError, "persist_error", "")
		return
	}
	pb.commit, pb.lists, pb.hashes = c.Commit, lists, hashesOf(lists)
	s.mu.Unlock()

	if err := s.notifyBase(reg, lists); err != nil {
		writeBaseError(w, http.StatusInternalServerError, "reload_error", "")
		return
	}
	writeJSON(w, http.StatusOK, BaseResponse{Recorded: true, Base: c.Commit})
}

// restoreBaseLocked puts the persisted base of a key back after a failed write, on disk too (best effort: the write that failed
// may have been the disk's). Callers hold s.mu for writing.
func (s *Server) restoreBaseLocked(key registrationKey, previous string, had bool) {
	if had {
		s.persistedBases[key] = previous
	} else {
		delete(s.persistedBases, key)
	}
	_ = s.saveBasesLocked()
}
