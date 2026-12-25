package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"

	"reddington/internal/platform"
)

// errFingerprintMismatch means the operator approved a different key from the one the request holds.
var errFingerprintMismatch = errors.New("the key fingerprint is not the one on the request")

// errNoConnection means no waiting request has the code.
var errNoConnection = errors.New("no waiting connection with that code (it may have expired)")

// AdminHandler is the operator's interface: list and approve or deny connections, list and revoke contributors. It is a
// separate handler from Handler and is never mounted on the public listener, which answers 404 for every /admin path. It
// refuses anything that is not from a loopback peer with the bearer token, and anything that carries a proxy header, so
// a tunnel pointed at it by mistake still gets nothing.
func (s *Server) AdminHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/connections", s.adminConnections)
	mux.HandleFunc("GET /admin/contributors", s.adminContributors)
	mux.HandleFunc("POST /admin/approve", s.adminApprove)
	mux.HandleFunc("POST /admin/deny", s.adminDeny)
	mux.HandleFunc("POST /admin/revoke", s.adminRevoke)
	return adminGuard(token, mux)
}

func adminGuard(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		proxied := r.Header.Get("CF-Connecting-IP") != "" || r.Header.Get("X-Forwarded-For") != "" ||
			r.Header.Get("Forwarded") != "" || r.Header.Get("X-Real-IP") != ""
		want := "Bearer " + token
		given := r.Header.Get("Authorization")
		if err != nil || ip == nil || !ip.IsLoopback() || proxied || token == "" ||
			subtle.ConstantTimeCompare([]byte(given), []byte(want)) != 1 {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) adminConnections(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"pending": s.pendingConnections()})
}

func (s *Server) adminContributors(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	list := make([]Contributor, 0, len(s.contributors))
	for _, c := range s.contributors {
		list = append(list, c)
	}
	s.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{"contributors": list})
}

func (s *Server) adminApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code        string `json:"code"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Code == "" || req.Fingerprint == "" {
		writeError(w, http.StatusBadRequest, "code_and_fingerprint_required")
		return
	}
	c, err := s.approveConnectionChecked(req.Code, req.Fingerprint)
	switch {
	case errors.Is(err, errNoConnection):
		writeError(w, http.StatusNotFound, "no_such_connection")
	case errors.Is(err, errFingerprintMismatch):
		writeError(w, http.StatusConflict, "fingerprint_mismatch")
	case err != nil:
		writeError(w, http.StatusUnprocessableEntity, "approve_failed")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"contributor_id": c.ID, "project": c.Project, "fingerprint": c.Fingerprint})
	}
}

func (s *Server) adminDeny(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Code == "" {
		writeError(w, http.StatusBadRequest, "code_required")
		return
	}
	if err := s.denyConnection(req.Code); err != nil {
		writeError(w, http.StatusNotFound, "no_such_connection")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
}

func (s *Server) adminRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ContributorID string `json:"contributor_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.ContributorID == "" {
		writeError(w, http.StatusBadRequest, "contributor_id_required")
		return
	}
	if _, ok := s.contributor(req.ContributorID); !ok {
		writeError(w, http.StatusNotFound, "no_such_contributor")
		return
	}
	if err := s.revokeContributor(req.ContributorID); err != nil {
		writeError(w, http.StatusInternalServerError, "revoke_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// NewAdminToken returns a fresh random 128-bit token as hex.
func NewAdminToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type adminDescriptor struct {
	Address string `json:"address"`
	Token   string `json:"token"`
}

func loopbackAddress(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("admin address %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("admin address %q is not a loopback IP address", addr)
	}
	return nil
}

// WriteAdminDescriptor records where the admin listener is and its token in state_dir/admin.json, readable by the owner
// only. The approve command reads it, so only a process that can read the state directory can approve anything.
func WriteAdminDescriptor(stateDir, address, token string) error {
	if err := loopbackAddress(address); err != nil {
		return err
	}
	raw, err := json.Marshal(adminDescriptor{Address: address, Token: token})
	if err != nil {
		return err
	}
	return platform.WriteFileAtomicOwnerOnly(filepath.Join(stateDir, "admin.json"), append(raw, '\n'))
}

// ReadAdminDescriptor returns the admin address and token the running server wrote.
func ReadAdminDescriptor(stateDir string) (address, token string, err error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, "admin.json")) //nolint:gosec // G304: the file lives in the operator's state directory
	if err != nil {
		return "", "", fmt.Errorf("read admin descriptor (is the server running?): %w", err)
	}
	var d adminDescriptor
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", "", fmt.Errorf("parse admin descriptor: %w", err)
	}
	if err := loopbackAddress(d.Address); err != nil || d.Token == "" {
		return "", "", errors.New("the admin descriptor is not usable")
	}
	return d.Address, d.Token, nil
}

// StateDir is where the server keeps its ledger, contributors and admin descriptor.
func (s *Server) StateDir() string { return s.stateDir }

// Fingerprint is the short key fingerprint the operator compares when approving.
func Fingerprint(pub ed25519.PublicKey) string { return fingerprint(pub) }

// ContributorID is the id the server assigns to a project and key.
func ContributorID(project string, pub ed25519.PublicKey) string { return contributorID(project, pub) }

// ResolveStateDir returns the directory the server keeps its state in for cfg.
func ResolveStateDir(cfg Config) (string, error) {
	if cfg.StateDir != "" {
		return cfg.StateDir, nil
	}
	dir, err := platform.StateDir(platform.AppName)
	if err != nil {
		return "", fmt.Errorf("resolve state dir: %w", err)
	}
	return dir, nil
}

// ServeAdmin starts the admin listener on a loopback port the system picks, with a fresh token, and records both in the
// state directory for the operator's commands. The returned function stops it and removes the descriptor. The public
// listener never serves these routes.
func (s *Server) ServeAdmin() (stop func(), err error) {
	token, err := NewAdminToken()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("admin listener: %w", err)
	}
	if err := WriteAdminDescriptor(s.stateDir, ln.Addr().String(), token); err != nil {
		_ = ln.Close()
		return nil, err
	}
	hs := &http.Server{Handler: s.AdminHandler(token), ReadHeaderTimeout: s.cfg.readHeaderTimeout()}
	go func() { _ = hs.Serve(ln) }()
	path := filepath.Join(s.stateDir, "admin.json")
	return func() {
		_ = hs.Close()
		_ = os.Remove(path)
	}, nil
}

// Contributor returns a connected contributor by id.
func (s *Server) Contributor(id string) (Contributor, bool) { return s.contributor(id) }

// RevokeContributor revokes a contributor by id, as the operator's revoke command does.
func (s *Server) RevokeContributor(id string) error { return s.revokeContributor(id) }
