package server

import (
	"crypto/ed25519"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"reddington/internal/protocol"
)

// FunctionSource supplies the function-project views: the open work in size bands and the briefing for one function. The
// coordinator builds them from the project's pinned function list and the ledger; they never hold target bytes.
type FunctionSource interface {
	// Bands returns the open work of a project, or false when the project has no function list.
	Bands(project string) (protocol.Bands, bool)
	// Packet returns the briefing for one function, or false when the project or function is unknown.
	Packet(project, function string) (protocol.Packet, bool)
}

// WithFunctions enables GET /bands and GET /packet. Without it neither endpoint exists.
func WithFunctions(source FunctionSource) Option {
	return func(srv *Server) { srv.functions = source }
}

func (s *Server) handleBands(w http.ResponseWriter, r *http.Request) {
	if s.functions == nil {
		http.NotFound(w, r)
		return
	}
	project := r.URL.Query().Get("project")
	if project == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	bands, ok := s.functions.Bands(project)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown_project")
		return
	}
	writeJSON(w, http.StatusOK, bands)
}

func (s *Server) handlePacket(w http.ResponseWriter, r *http.Request) {
	if s.functions == nil {
		http.NotFound(w, r)
		return
	}
	project, function := r.URL.Query().Get("project"), r.URL.Query().Get("function")
	if project == "" || function == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validFunction(function) {
		writeError(w, http.StatusBadRequest, "bad_function")
		return
	}
	packet, ok := s.functions.Packet(project, function)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown_function")
		return
	}
	writeJSON(w, http.StatusOK, packet)
}

// maxGiveupReason is the longest reason a giveup may carry.
const maxGiveupReason = 200

// GiveupRequest hands a function back. It names a lease the server issued for that function, so only someone who held the
// function can write about it, and it carries a short reason and, optionally, the SHA-256 of the closest source reached.
// It never carries source text, bytes or disassembly.
type GiveupRequest struct {
	Project             string `json:"project"`
	Hash                string `json:"hash"`
	Function            string `json:"function"`
	LeaseID             string `json:"lease_id"`
	Reason              string `json:"reason"`
	ClosestSourceSHA256 string `json:"closest_source_sha256,omitempty"`
	ContributorID       string `json:"contributor_id"`
	// SignedAtUnix and Signature work as in LeaseRequest.
	SignedAtUnix int64  `json:"signed_at_unix,omitempty"`
	Signature    []byte `json:"signature,omitempty"`
}

// GiveupResponse acknowledges a recorded giveup.
type GiveupResponse struct {
	Recorded bool `json:"recorded"`
}

func (s *Server) handleGiveup(w http.ResponseWriter, r *http.Request) {
	var req GiveupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.Project == "" || req.Hash == "" || req.Function == "" || req.LeaseID == "" || req.Reason == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validHash(req.Hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}
	if !validFunction(req.Function) {
		writeError(w, http.StatusBadRequest, "bad_function")
		return
	}
	if !validReason(req.Reason) {
		writeError(w, http.StatusBadRequest, "bad_reason")
		return
	}
	closest := "-"
	if req.ClosestSourceSHA256 != "" {
		if !validHash(req.ClosestSourceSHA256) {
			writeError(w, http.StatusBadRequest, "bad_hash")
			return
		}
		closest = strings.ToLower(req.ClosestSourceSHA256)
	}

	s.mu.Lock()
	reg, ok := s.registrations[registrationKey{ProjectID: req.Project, ConfigHash: req.Hash}]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "unregistered_project")
		return
	}
	if reg.RequireContributorKeys {
		unsigned := req
		unsigned.Signature = nil
		payload, err := canonicalJSON(unsigned)
		if err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "canonical_error")
			return
		}
		if aerr := s.checkSignedRequestLocked(reg, req.ContributorID, req.SignedAtUnix, payload, req.Signature); aerr != nil {
			s.mu.Unlock()
			writeError(w, aerr.status, aerr.code)
			return
		}
	}
	lease, ok := s.leases[req.LeaseID]
	if ok && reg.RequireContributorKeys && s.leaseOwners[lease.ID] != req.ContributorID {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "lease_not_yours")
		return
	}
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "unknown_lease")
		return
	}
	if lease.ProjectID != req.Project || lease.ConfigHash != req.Hash || lease.Function != req.Function {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "mismatched_lease")
		return
	}
	if s.now().Unix() >= lease.ExpiresAtUnix {
		s.mu.Unlock()
		writeError(w, http.StatusGone, "expired_lease")
		return
	}
	s.appendEventLocked("giveup", reg, lease.JobKey, lease.Generator, req.ContributorID, req.Function+" "+closest+" "+req.Reason)
	err := s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "persist_error")
		return
	}
	writeJSON(w, http.StatusOK, GiveupResponse{Recorded: true})
}

// validReason accepts one line of printable text of at most maxGiveupReason characters.
func validReason(reason string) bool {
	if utf8.RuneCountInString(reason) > maxGiveupReason {
		return false
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return false
		}
	}
	return strings.TrimSpace(reason) != ""
}

// maxVerifiedSize is the largest function size a confirmation may declare; it is the gate's own limit.
const maxVerifiedSize = 1 << 20

// VerifiedRequest is the trusted verifier's confirmation of a claimed match: the claim, signed with the verifier's key.
type VerifiedRequest struct {
	Claim     protocol.VerifiedClaim `json:"claim"`
	Signature []byte                 `json:"signature"`
}

// VerifiedResponse says whether the confirmation was new.
type VerifiedResponse struct {
	Recorded bool `json:"recorded"`
}

func (s *Server) handleVerified(w http.ResponseWriter, r *http.Request) {
	var req VerifiedRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	c := req.Claim
	if c.Project == "" || c.Hash == "" || c.Function == "" || c.RowKey == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validHash(c.Hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}
	if !validFunction(c.Function) || strings.ContainsAny(c.RowKey, " \t\r\n") {
		writeError(w, http.StatusBadRequest, "bad_function")
		return
	}

	if c.Size < 0 || c.Size > maxVerifiedSize {
		writeError(w, http.StatusBadRequest, "bad_size")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	reg, ok := s.registrations[registrationKey{ProjectID: c.Project, ConfigHash: c.Hash}]
	if !ok {
		writeError(w, http.StatusNotFound, "unregistered_project")
		return
	}
	if len(reg.VerifierKey) != ed25519.PublicKeySize {
		writeError(w, http.StatusForbidden, "no_verifier")
		return
	}
	payload, err := canonicalJSON(c)
	if err != nil || !ed25519.Verify(reg.VerifierKey, payload, req.Signature) {
		writeError(w, http.StatusUnauthorized, "bad_signature")
		return
	}
	detail := c.Function + " " + c.RowKey
	var claimed, confirmed bool
	for _, ev := range s.events {
		// A confirmation may carry the size after the claim's own detail; the claim and its size are one confirmation.
		if ev.ProjectID != c.Project || ev.ConfigHash != c.Hash || (ev.Detail != detail && !strings.HasPrefix(ev.Detail, detail+" ")) {
			continue
		}
		claimed = claimed || ev.Kind == "match"
		confirmed = confirmed || ev.Kind == "verified"
	}
	if !claimed {
		writeError(w, http.StatusNotFound, "unknown_claim")
		return
	}
	if confirmed {
		writeJSON(w, http.StatusOK, VerifiedResponse{Recorded: false})
		return
	}
	if c.Size > 0 {
		detail += " " + strconv.Itoa(c.Size)
	}
	s.appendEventLocked("verified", reg, "", "", "", detail)
	if err := s.persistLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_error")
		return
	}
	writeJSON(w, http.StatusOK, VerifiedResponse{Recorded: true})
}

// RefusedRequest is the trusted verifier's record that a function was left out of a landing: the claim, signed with the
// verifier's key.
type RefusedRequest struct {
	Claim     protocol.RefusedClaim `json:"claim"`
	Signature []byte                `json:"signature"`
}

// RefusedResponse says whether the refusal was new.
type RefusedResponse struct {
	Recorded bool `json:"recorded"`
}

// handleRefused writes a "refused" ledger event, detail "<function> <reason>". Only the verifier key may sign it. It needs
// no earlier "match" event: a landing batch comes from fleet runs, not from leases. The ledger is the only writer of its own
// file, so a landing process records its refusals here instead of appending to the file.
func (s *Server) handleRefused(w http.ResponseWriter, r *http.Request) {
	var req RefusedRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	c := req.Claim
	if c.Project == "" || c.Hash == "" || c.Function == "" || c.Reason == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validHash(c.Hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}
	if !validFunction(c.Function) {
		writeError(w, http.StatusBadRequest, "bad_function")
		return
	}
	if !validReason(c.Reason) {
		writeError(w, http.StatusBadRequest, "bad_reason")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	reg, ok := s.registrations[registrationKey{ProjectID: c.Project, ConfigHash: c.Hash}]
	if !ok {
		writeError(w, http.StatusNotFound, "unregistered_project")
		return
	}
	if len(reg.VerifierKey) != ed25519.PublicKeySize {
		writeError(w, http.StatusForbidden, "no_verifier")
		return
	}
	payload, err := canonicalJSON(c)
	if err != nil || !ed25519.Verify(reg.VerifierKey, payload, req.Signature) {
		writeError(w, http.StatusUnauthorized, "bad_signature")
		return
	}
	detail := c.Function + " " + c.Reason
	for _, ev := range s.events {
		if ev.Kind == "refused" && ev.ProjectID == c.Project && ev.ConfigHash == c.Hash && ev.Detail == detail {
			writeJSON(w, http.StatusOK, RefusedResponse{Recorded: false})
			return
		}
	}
	s.appendEventLocked("refused", reg, "", "", "", detail)
	if err := s.persistLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_error")
		return
	}
	writeJSON(w, http.StatusOK, RefusedResponse{Recorded: true})
}
