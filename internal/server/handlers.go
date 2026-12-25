package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"

	"reddington/internal/protocol"
)

// Handler returns the public HTTP surface. Method-qualified patterns keep each
// endpoint fail-closed on the wrong verb.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /projects", s.handleProjects)
	mux.HandleFunc("GET /manifest", s.handleManifest)
	mux.HandleFunc("POST /lease", s.handleLease)
	mux.HandleFunc("POST /renew", s.handleRenew)
	mux.HandleFunc("POST /result", s.handleResult)
	mux.HandleFunc("GET /ledger", s.handleLedger)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /agents.md", s.handleAgentsMD)
	mux.HandleFunc("GET /kit/version", s.handleKitVersion)
	mux.HandleFunc("GET /bands", s.handleBands)
	mux.HandleFunc("POST /giveup", s.handleGiveup)
	mux.HandleFunc("POST /verified", s.handleVerified)
	mux.HandleFunc("POST /refused", s.handleRefused)
	mux.HandleFunc("POST /base", s.handleBase)
	mux.HandleFunc("POST /connect", s.handleConnect)
	mux.HandleFunc("POST /connect/poll", s.handleConnectPoll)
	mux.HandleFunc("GET /packet", s.handlePacket)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorBody{Error: code})
}

func decodeJSON(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func newID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{Status: "ok"})
}

// handleProjects publishes the public project directory. Only fields already
// present in a repo's public config are returned; no paths, keys or identities.
func (s *Server) handleProjects(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	projects := make([]PublicProject, 0, len(s.registrations))
	for _, reg := range s.registrations {
		projects = append(projects, PublicProject{
			ProjectID:              reg.ProjectID,
			ConfigHash:             reg.ConfigHash,
			HashVersion:            reg.HashVersion,
			Repo:                   reg.Repo,
			BaseCommit:             s.baseLocked(reg),
			RequireContributorKeys: reg.RequireContributorKeys,
		})
	}
	s.mu.RUnlock()
	sort.Slice(projects, func(i, j int) bool {
		if projects[i].ProjectID != projects[j].ProjectID {
			return projects[i].ProjectID < projects[j].ProjectID
		}
		return projects[i].ConfigHash < projects[j].ConfigHash
	})
	writeJSON(w, http.StatusOK, projects)
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	project := r.URL.Query().Get("project")
	hash := r.URL.Query().Get("hash")
	if project == "" || hash == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validHash(hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}

	s.mu.RLock()
	reg, ok := s.registrations[registrationKey{ProjectID: project, ConfigHash: hash}]
	pub := s.signer.PublicKey()
	base := reg.BaseCommit
	var hashes listHashes
	if ok {
		base, hashes = s.baseLocked(reg), s.hashesLocked(reg)
	}
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, "unregistered_project")
		return
	}

	versions := make(map[string]string, len(reg.GeneratorVersions))
	for k, v := range reg.GeneratorVersions {
		versions[k] = v
	}
	manifest := protocol.Manifest{
		ProjectID:         reg.ProjectID,
		ConfigHash:        reg.ConfigHash,
		HashVersion:       reg.HashVersion,
		Repo:              reg.Repo,
		BaseCommit:        base,
		CompilerID:        reg.CompilerID,
		GeneratorVersions: versions,
		ShardCount:        reg.ShardCount,
		AssetManifestURL:  reg.AssetManifestURL,
		ServerPublicKey:   base64.StdEncoding.EncodeToString(pub),
		PRLabels:          slices.Clone(reg.PRLabels),
		FunctionsSHA256:   hashes.functions,
		OpenSHA256:        hashes.open,
		SymbolsSHA256:     hashes.symbols,
	}
	payload, err := canonicalJSON(manifest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "canonical_error")
		return
	}
	sig, err := s.signer.Sign(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign_error")
		return
	}
	writeJSON(w, http.StatusOK, protocol.SignedEnvelope{Payload: payload, Signature: sig})
}

func (s *Server) handleLease(w http.ResponseWriter, r *http.Request) {
	var req LeaseRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.Project == "" || req.Hash == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validHash(req.Hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}
	if req.Generator == "" {
		writeError(w, http.StatusBadRequest, "bad_generator")
		return
	}
	if req.Function != "" && !validFunction(req.Function) {
		writeError(w, http.StatusBadRequest, "bad_function")
		return
	}
	shardCount := req.ShardCount
	if shardCount <= 0 {
		shardCount = DefaultShardCount
	}
	if shardCount > 1_000_000 {
		writeError(w, http.StatusBadRequest, "bad_shard_count")
		return
	}

	id, err := newID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error")
		return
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
	seqKey := req.Project + "\x00" + req.Hash + "\x00" + req.Generator
	if req.Function != "" {
		seqKey += "\x00" + req.Function // each function has its own shard sequence
	}
	seq := s.nextShard[seqKey]
	s.nextShard[seqKey] = seq + 1
	index := seq % shardCount
	jk := jobKeyFor(req.Project, req.Hash, req.Generator, req.Function, index, shardCount)
	lease := protocol.Lease{
		ID:            id,
		JobKey:        jk,
		ProjectID:     reg.ProjectID,
		ConfigHash:    reg.ConfigHash,
		Generator:     req.Generator,
		Function:      req.Function,
		ShardIndex:    index,
		ShardCount:    shardCount,
		ExpiresAtUnix: s.now().Add(s.LeaseTTL()).Unix(),
	}
	s.leases[id] = lease
	s.leaseOwners[id] = req.ContributorID
	s.countersLocked(reg).jobsLeased++
	leaseDetail := fmt.Sprint(index)
	if req.Function != "" {
		leaseDetail += " " + req.Function
	}
	s.appendEventLocked("lease", reg, jk, req.Generator, req.ContributorID, leaseDetail)
	err = s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "persist_error")
		return
	}

	payload, err := canonicalJSON(lease)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "canonical_error")
		return
	}
	sig, err := s.signer.Sign(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign_error")
		return
	}
	writeJSON(w, http.StatusOK, SignedLease{Lease: lease, Signature: sig})
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	var req RenewRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	payload, err := canonicalJSON(req.Lease)
	if err != nil || !s.signer.Verify(payload, req.Signature) {
		writeError(w, http.StatusUnauthorized, "bad_signature")
		return
	}

	s.mu.Lock()
	lease, ok := s.leases[req.Lease.ID]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "unknown_lease")
		return
	}
	if lease.JobKey != req.Lease.JobKey || lease.ProjectID != req.Lease.ProjectID || lease.ConfigHash != req.Lease.ConfigHash {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "mismatched_lease")
		return
	}
	if s.now().Unix() >= lease.ExpiresAtUnix {
		s.mu.Unlock()
		writeError(w, http.StatusGone, "expired_lease")
		return
	}
	reg, ok := s.registrations[registrationKey{ProjectID: lease.ProjectID, ConfigHash: lease.ConfigHash}]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "unregistered_project")
		return
	}
	lease.ExpiresAtUnix = s.now().Add(s.LeaseTTL()).Unix()
	s.leases[lease.ID] = lease
	s.appendEventLocked("renew", reg, lease.JobKey, lease.Generator, "", "")
	err = s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "persist_error")
		return
	}

	payload, err = canonicalJSON(lease)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "canonical_error")
		return
	}
	sig, err := s.signer.Sign(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign_error")
		return
	}
	writeJSON(w, http.StatusOK, SignedLease{Lease: lease, Signature: sig})
}

func (s *Server) handleResult(w http.ResponseWriter, r *http.Request) {
	var req ResultRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	res := req.Result
	if res.ProjectID == "" || res.ConfigHash == "" || res.LeaseID == "" || res.JobKey == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	if !validHash(res.ConfigHash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}
	if len(res.Rows) == 0 {
		writeError(w, http.StatusBadRequest, "empty_result")
		return
	}

	s.mu.RLock()
	reg, ok := s.registrations[registrationKey{ProjectID: res.ProjectID, ConfigHash: res.ConfigHash}]
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, "unregistered_project")
		return
	}

	leasePayload, err := canonicalJSON(req.Lease)
	if err != nil || !s.signer.Verify(leasePayload, req.LeaseSignature) {
		writeError(w, http.StatusUnauthorized, "bad_signature")
		return
	}
	resultPayload, err := canonicalJSON(res)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "bad_signature")
		return
	}
	if reg.RequireContributorKeys {
		s.mu.RLock()
		aerr := s.checkSignedResultLocked(reg, res.ContributorID, resultPayload, req.Signature)
		s.mu.RUnlock()
		if aerr != nil {
			writeError(w, aerr.status, aerr.code)
			return
		}
	} else if len(reg.PublicKey) != ed25519.PublicKeySize || !ed25519.Verify(reg.PublicKey, resultPayload, req.Signature) {
		writeError(w, http.StatusUnauthorized, "bad_signature")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	lease, ok := s.leases[res.LeaseID]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown_lease")
		return
	}
	if req.Lease.ID != res.LeaseID || req.Lease.JobKey != res.JobKey ||
		lease.JobKey != res.JobKey || lease.ProjectID != res.ProjectID ||
		lease.ConfigHash != res.ConfigHash || lease.ID != req.Lease.ID || lease.Function != res.Function {
		writeError(w, http.StatusBadRequest, "mismatched_lease")
		return
	}
	if s.now().Unix() >= lease.ExpiresAtUnix {
		writeError(w, http.StatusGone, "expired_lease")
		return
	}
	if reg.RequireContributorKeys && s.leaseOwners[lease.ID] != res.ContributorID {
		writeError(w, http.StatusForbidden, "lease_not_yours")
		return
	}

	// Validate the entire batch before committing anything: no partial merges.
	batch := make(map[string]bool, len(res.Rows))
	for _, row := range res.Rows {
		if row.Key == "" {
			writeError(w, http.StatusBadRequest, "bad_row")
			return
		}
		rowID := res.JobKey + "\x00" + row.Key
		if batch[rowID] || s.seenRows[rowID] {
			writeJSON(w, http.StatusConflict, ResultResponse{Accepted: 0, Duplicate: true})
			return
		}
		batch[rowID] = true
	}

	counters := s.countersLocked(reg)
	for _, row := range res.Rows {
		rowID := res.JobKey + "\x00" + row.Key
		s.seenRows[rowID] = true
		counters.rowsAccepted++
		if row.Outcome == "match" || row.Outcome == "verified" {
			counters.matches++
		}
		if row.BuildError {
			counters.buildErrors++
		}
		s.appendEventLocked("result", reg, res.JobKey, lease.Generator, res.ContributorID, row.Key)
		if lease.Function != "" && (row.Outcome == "match" || row.Outcome == "verified") {
			// The result event does not say which function or outcome; this one does, for the agent kit's progress.
			s.appendEventLocked("match", reg, res.JobKey, lease.Generator, res.ContributorID, lease.Function+" "+row.Key)
		}
	}
	if err := s.persistLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_error")
		return
	}
	writeJSON(w, http.StatusOK, ResultResponse{Accepted: len(res.Rows)})
}

func (s *Server) handleLedger(w http.ResponseWriter, r *http.Request) {
	project := r.URL.Query().Get("project")
	hash := r.URL.Query().Get("hash")
	if hash != "" && !validHash(hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}
	s.mu.RLock()
	events := append([]protocol.LedgerEvent(nil), s.events...)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	for _, ev := range events {
		if project != "" && ev.ProjectID != project {
			continue
		}
		if hash != "" && ev.ConfigHash != hash {
			continue
		}
		line, err := canonicalJSON(ev)
		if err != nil {
			return
		}
		_, _ = w.Write(line)
		_, _ = w.Write([]byte("\n"))
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	project := r.URL.Query().Get("project")
	hash := r.URL.Query().Get("hash")
	if hash != "" && !validHash(hash) {
		writeError(w, http.StatusBadRequest, "bad_hash")
		return
	}

	s.mu.RLock()
	projects := make([]ProjectMetrics, 0, len(s.counts))
	total := 0
	for _, c := range s.counts {
		if c.rowsAccepted == 0 {
			continue
		}
		if project != "" && c.projectID != project {
			continue
		}
		if hash != "" && c.configHash != hash {
			continue
		}
		projects = append(projects, ProjectMetrics{
			ProjectID:    c.projectID,
			ConfigHash:   c.configHash,
			JobsLeased:   c.jobsLeased,
			RowsAccepted: c.rowsAccepted,
			Matches:      c.matches,
			BuildErrors:  c.buildErrors,
		})
		total += c.rowsAccepted
	}
	s.mu.RUnlock()

	metrics := Metrics{
		Projects:        projects,
		TotalRows:       total,
		GeneratedAtUnix: s.now().Unix(),
	}
	payload, err := canonicalJSON(metrics)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "canonical_error")
		return
	}
	sig, err := s.signer.Sign(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign_error")
		return
	}
	writeJSON(w, http.StatusOK, protocol.SignedEnvelope{Payload: payload, Signature: sig})
}
