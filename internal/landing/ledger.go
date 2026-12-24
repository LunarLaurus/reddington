package landing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"reddington/internal/protocol"
)

// RefusalSink records that a function was left out of a landing because it broke the project's checks.
type RefusalSink interface {
	Refuse(ctx context.Context, function, reason string) error
}

// RefusalReason is the public reason for a refusal: the name of the tool that was red, and nothing the tool printed. The
// ledger is served as it is, so the reason may hold no path, host or tool output.
func RefusalReason(red *RedError) string {
	if red == nil || red.Command == "" {
		return "landing check red"
	}
	return "landing check red: " + red.Command
}

// ServerLedger records refusals in the coordinator's ledger through POST /refused, signed with the project's verifier key.
// The coordinator is the only writer of its ledger file, so a landing process asks it instead of appending.
type ServerLedger struct {
	// URL is the coordinator's base URL.
	URL string
	// Project and ConfigHash name the registration the refusal belongs to.
	Project, ConfigHash string
	// Key is the verifier's private key.
	Key ed25519.PrivateKey
	// Client is the HTTP client; nil means one with a 30 second timeout.
	Client *http.Client
}

// Refuse implements RefusalSink.
func (s *ServerLedger) Refuse(ctx context.Context, function, reason string) error {
	if s == nil || s.URL == "" || s.Project == "" || s.ConfigHash == "" || len(s.Key) != ed25519.PrivateKeySize {
		return errors.New("landing: the ledger needs the coordinator URL, the project, its config hash and the verifier key")
	}
	claim := protocol.RefusedClaim{Project: s.Project, Hash: s.ConfigHash, Function: function, Reason: reason}
	payload, err := protocol.CanonicalJSON(claim)
	if err != nil {
		return fmt.Errorf("landing: canonicalise refusal: %w", err)
	}
	body, err := json.Marshal(struct {
		Claim     protocol.RefusedClaim `json:"claim"`
		Signature []byte                `json:"signature"`
	}{claim, ed25519.Sign(s.Key, payload)})
	if err != nil {
		return err
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+"/refused", bytes.NewReader(body))
	if err != nil {
		return errors.New("landing: build refusal request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("landing: POST /refused: the coordinator could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("landing: POST /refused: status %d", resp.StatusCode)
	}
	return nil
}
