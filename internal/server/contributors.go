package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/platform"
)

// Contributor is a connected agent or person: the server assigned the id, and the public key it signs requests with is
// bound to it. The private key never reaches the server.
type Contributor struct {
	ID          string `json:"id"`
	Project     string `json:"project"`
	Label       string `json:"label"`
	PublicKey   string `json:"public_key"` // base64
	Fingerprint string `json:"fingerprint"`
	CreatedUnix int64  `json:"created_unix"`
	Revoked     bool   `json:"revoked,omitempty"`
}

// Key returns the contributor's public key.
func (c Contributor) Key() ed25519.PublicKey {
	raw, err := base64.StdEncoding.DecodeString(c.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(raw)
}

type contributorFile struct {
	Contributors []Contributor `json:"contributors"`
}

// fingerprint is the SHA-256 of the key as 16 colon-separated bytes, short enough to read aloud and compare.
func fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	var groups []string
	for _, b := range sum[:16] {
		groups = append(groups, hex.EncodeToString([]byte{b}))
	}
	return strings.Join(groups, ":")
}

// contributorID builds the id the server assigns: the project id (lower case, cut to fit) and sixteen hex digits of the key
// hash. The tail is too long to grind a collision for, and addContributor refuses a different key for a held id anyway. The same project and key always give the same id; an agent never chooses it.
func contributorID(project string, pub ed25519.PublicKey) string {
	var b strings.Builder
	for _, r := range strings.ToLower(project) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	prefix := b.String()
	if len(prefix) > 47 {
		prefix = prefix[:47]
	}
	sum := sha256.Sum256(pub)
	return prefix + "-" + hex.EncodeToString(sum[:8])
}

func (s *Server) contributorsPath() string { return filepath.Join(s.stateDir, "contributors.json") }

// loadContributors reads contributors.json; a missing file means none.
func (s *Server) loadContributors() error {
	s.contributors = map[string]Contributor{}
	raw, err := os.ReadFile(s.contributorsPath()) //nolint:gosec // G304: the file lives in the operator's state directory
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read contributors: %w", err)
	}
	var file contributorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return fmt.Errorf("parse contributors: %w", err)
	}
	for _, c := range file.Contributors {
		if c.ID == "" || c.Key() == nil {
			return fmt.Errorf("contributors file holds an unusable entry %q", c.ID)
		}
		s.contributors[c.ID] = c
	}
	return nil
}

// persistContributorsLocked writes contributors.json atomically with owner-only permissions. The caller holds s.mu.
func (s *Server) persistContributorsLocked() error {
	file := contributorFile{Contributors: make([]Contributor, 0, len(s.contributors))}
	for _, c := range s.contributors {
		file.Contributors = append(file.Contributors, c)
	}
	sort.Slice(file.Contributors, func(i, j int) bool { return file.Contributors[i].ID < file.Contributors[j].ID })
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := platform.WriteFileAtomic(s.contributorsPath(), append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("persist contributors: %w", err)
	}
	return nil
}

// registrationForLocked finds a registration of the project (any generation). The caller holds s.mu.
func (s *Server) registrationForLocked(project string) (Registration, bool) {
	var found Registration
	var ok bool
	for _, reg := range s.registrations {
		if reg.ProjectID == project && (!ok || reg.ConfigHash < found.ConfigHash) {
			found, ok = reg, true
		}
	}
	return found, ok
}

// contributor returns a connected contributor by id.
func (s *Server) contributor(id string) (Contributor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.contributors[id]
	return c, ok
}

// addContributor binds a public key to a new server-assigned contributor id and records a "connect" ledger event. The same
// key for the same project is the same contributor; a revoked key stays revoked.
func (s *Server) addContributor(project, label string, pub ed25519.PublicKey) (Contributor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addContributorLocked(project, label, pub)
}

func (s *Server) addContributorLocked(project, label string, pub ed25519.PublicKey) (Contributor, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Contributor{}, errors.New("the public key must be an Ed25519 key")
	}
	reg, ok := s.registrationForLocked(project)
	if !ok {
		return Contributor{}, fmt.Errorf("project %q is not registered", project)
	}
	id := contributorID(project, pub)
	if existing, ok := s.contributors[id]; ok {
		if existing.PublicKey != base64.StdEncoding.EncodeToString(pub) {
			return Contributor{}, fmt.Errorf("contributor id collision: %s already belongs to another key", id)
		}
		if existing.Revoked {
			return Contributor{}, fmt.Errorf("contributor %s was revoked", id)
		}
		return existing, nil
	}
	c := Contributor{
		ID: id, Project: project, Label: label, PublicKey: base64.StdEncoding.EncodeToString(pub),
		Fingerprint: fingerprint(pub), CreatedUnix: s.now().Unix(),
	}
	s.contributors[id] = c
	s.appendEventLocked("connect", reg, "", "", id, c.Fingerprint)
	if err := s.persistContributorsLocked(); err != nil {
		delete(s.contributors, id)
		return Contributor{}, err
	}
	if err := s.persistLocked(); err != nil {
		return Contributor{}, err
	}
	return c, nil
}

// revokeContributor stops a contributor's key from signing requests and records a "revoke" ledger event.
func (s *Server) revokeContributor(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contributors[id]
	if !ok {
		return fmt.Errorf("no contributor %q", id)
	}
	reg, ok := s.registrationForLocked(c.Project)
	if !ok {
		return fmt.Errorf("project %q is not registered", c.Project)
	}
	if c.Revoked {
		return nil
	}
	c.Revoked = true
	s.contributors[id] = c
	s.appendEventLocked("revoke", reg, "", "", id, c.Fingerprint)
	if err := s.persistContributorsLocked(); err != nil {
		return err
	}
	return s.persistLocked()
}
