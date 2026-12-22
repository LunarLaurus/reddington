package trusted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"reddington/internal/protocol"
)

// VerifiedSink is a Sink that also learns the project, the config hash, the function and the declared size of a confirmed row. For a func-bytes
// project the processor calls SubmitVerified instead of Submit, so the coordinator can close the function.
type VerifiedSink interface {
	Sink
	SubmitVerified(project, configHash, function string, size int, row protocol.ResultRow) error
}

// ServerVerifiedSink tells the coordinator that the trusted verifier repeated the gate for a claimed match and the gate said
// SAME. It signs the claim with the verifier's key; the coordinator checks it against the verifier key it registered for the
// project, so a contributor cannot close a function by claiming it.
type ServerVerifiedSink struct {
	// ServerURL is the coordinator's base URL.
	ServerURL string
	// Key is the verifier's private key.
	Key ed25519.PrivateKey
	// Client is the HTTP client; nil means one with a 30 second timeout.
	Client *http.Client
}

// Submit refuses: a confirmation without a function cannot be recorded.
func (s *ServerVerifiedSink) Submit(protocol.ResultRow) error {
	return errors.New("trusted: a confirmation must name its function; use SubmitVerified")
}

// SubmitVerified posts the signed claim to POST /verified.
func (s *ServerVerifiedSink) SubmitVerified(project, configHash, function string, size int, row protocol.ResultRow) error {
	claim := protocol.VerifiedClaim{Project: project, Hash: configHash, Function: function, RowKey: row.Key, Size: size}
	payload, err := protocol.CanonicalJSON(claim)
	if err != nil {
		return fmt.Errorf("trusted: canonicalise claim: %w", err)
	}
	body, err := json.Marshal(struct {
		Claim     protocol.VerifiedClaim `json:"claim"`
		Signature []byte                 `json:"signature"`
	}{claim, ed25519.Sign(s.Key, payload)})
	if err != nil {
		return err
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.ServerURL+"/verified", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("trusted: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("trusted: POST /verified: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("trusted: POST /verified: status %d", resp.StatusCode)
	}
	return nil
}
