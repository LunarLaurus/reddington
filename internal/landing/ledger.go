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
	"net/url"
	"strings"
	"time"

	"reddington/internal/protocol"
)

// RefusalSink records that a function was left out of a landing because it broke the project's checks.
type RefusalSink interface {
	Refuse(ctx context.Context, function, reason string) error
	// Refused returns the names of the functions the ledger already holds as refused for the sink's project and config hash.
	Refused(ctx context.Context) (map[string]bool, error)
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

func (s *ServerLedger) ready() error {
	if s == nil || s.URL == "" || s.Project == "" || s.ConfigHash == "" || len(s.Key) != ed25519.PrivateKeySize {
		return errors.New("landing: the ledger needs the coordinator URL, the project, its config hash and the verifier key")
	}
	return nil
}

// Refused implements RefusalSink. It reads the coordinator's public GET /ledger for the project and config hash and keeps the
// function of every "refused" event, whose detail is "<function> <reason>". The request is unsigned and read-only.
func (s *ServerLedger) Refused(ctx context.Context) (map[string]bool, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	query := url.Values{"project": {s.Project}, "hash": {s.ConfigHash}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.URL, "/")+"/ledger?"+query.Encode(), nil)
	if err != nil {
		return nil, errors.New("landing: build ledger request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("landing: GET /ledger: the coordinator could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("landing: GET /ledger: status %d", resp.StatusCode)
	}
	refused := map[string]bool{}
	dec := json.NewDecoder(resp.Body)
	for {
		var ev protocol.LedgerEvent
		if err := dec.Decode(&ev); errors.Is(err, io.EOF) {
			return refused, nil
		} else if err != nil {
			return nil, errors.New("landing: GET /ledger: the reply is not a ledger")
		}
		if ev.Kind != "refused" || ev.ProjectID != s.Project || ev.ConfigHash != s.ConfigHash {
			continue
		}
		if function, _, _ := strings.Cut(ev.Detail, " "); function != "" {
			refused[function] = true
		}
	}
}

// Refuse implements RefusalSink.
func (s *ServerLedger) Refuse(ctx context.Context, function, reason string) error {
	if err := s.ready(); err != nil {
		return err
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
