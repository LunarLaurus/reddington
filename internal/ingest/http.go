package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// bearerToken holds a credential without ever rendering it in logs, errors or
// struct formatting.
type bearerToken string

func (bearerToken) String() string { return "[REDACTED]" }

// HTTPSink posts points to a Qdrant-compatible upsert endpoint. The token is
// supplied at construction, sent only as a request header, and never stored in
// a point, payload, log or error.
type HTTPSink struct {
	endpoint   string
	collection string
	token      bearerToken
	client     *http.Client
}

type upsertRequest struct {
	Points []Point `json:"points"`
}

// NewHTTPSink builds a sink for endpoint (a base URL, optionally with a path
// prefix) and collection. A Qdrant bearer token is optional; credentials and
// query parameters in the endpoint are rejected so a token cannot hide in a
// URL that might later be logged.
func NewHTTPSink(endpoint, collection, token string) (*HTTPSink, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("ingest: invalid endpoint %q", endpoint)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("ingest: endpoint must not contain credentials, query or fragment")
	}
	if !validCollection(collection) {
		return nil, fmt.Errorf("ingest: invalid collection %q", collection)
	}
	return &HTTPSink{
		endpoint:   strings.TrimRight(u.String(), "/"),
		collection: collection,
		token:      bearerToken(token),
		client:     &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func validCollection(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

// String redacts the credential even when the sink is formatted with %+v.
func (s *HTTPSink) String() string {
	if s == nil {
		return "ingest.HTTPSink(nil)"
	}
	return fmt.Sprintf("ingest.HTTPSink{endpoint:%s, collection:%s, token:%s}", s.endpoint, s.collection, s.token)
}

// Upsert sends one canonical Qdrant upsert request. An empty batch is a no-op.
func (s *HTTPSink) Upsert(ctx context.Context, points []Point) error {
	if s == nil {
		return errors.New("ingest: nil sink")
	}
	if len(points) == 0 {
		return nil
	}
	body, err := json.Marshal(upsertRequest{Points: points})
	if err != nil {
		return fmt.Errorf("ingest: marshal upsert: %w", err)
	}
	target := s.endpoint + "/collections/" + s.collection + "/points/upsert?wait=true"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("ingest: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+string(s.token))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("ingest: qdrant upsert: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		detail := strings.TrimSpace(string(raw))
		if s.token != "" {
			detail = strings.ReplaceAll(detail, string(s.token), "[REDACTED]")
		}
		return fmt.Errorf("ingest: qdrant upsert: status %d: %s", resp.StatusCode, detail)
	}
	return nil
}
