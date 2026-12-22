package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type capturedRequest struct {
	method      string
	path        string
	rawQuery    string
	contentType string
	auth        string
	body        []byte
}

func captureServer(t *testing.T, status int, response string) (*httptest.Server, <-chan capturedRequest) {
	t.Helper()
	ch := make(chan capturedRequest, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ch <- capturedRequest{
			method:      r.Method,
			path:        r.URL.Path,
			rawQuery:    r.URL.RawQuery,
			contentType: r.Header.Get("Content-Type"),
			auth:        r.Header.Get("Authorization"),
			body:        body,
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	return srv, ch
}

func TestHTTPSinkPostsExactEndpointAndPayload(t *testing.T) {
	srv, ch := captureServer(t, http.StatusOK, `{"result":{"operation_id":1},"status":"ok"}`)
	sink, err := NewHTTPSink(srv.URL, "priors", "secret-token-xyz")
	if err != nil {
		t.Fatal(err)
	}
	point := Point{
		ID:     PointID("bh", "h1", "", "i1"),
		Vector: []float32{0.25, -0.5},
		Payload: map[string]any{
			"project_id":  "bh",
			"config_hash": "h1",
			"input_hash":  "i1",
			"lesson":      "lesson one",
		},
	}
	if err := sink.Upsert(context.Background(), []Point{point}); err != nil {
		t.Fatal(err)
	}
	got := <-ch
	if got.method != http.MethodPost {
		t.Fatalf("method = %q, want POST", got.method)
	}
	if got.path != "/collections/priors/points/upsert" {
		t.Fatalf("path = %q", got.path)
	}
	if got.rawQuery != "wait=true" {
		t.Fatalf("query = %q, want wait=true", got.rawQuery)
	}
	if got.contentType != "application/json" {
		t.Fatalf("content type = %q", got.contentType)
	}
	if got.auth != "Bearer secret-token-xyz" {
		t.Fatalf("authorization = %q", got.auth)
	}
	var body struct {
		Points []Point `json:"points"`
	}
	if err := json.Unmarshal(got.body, &body); err != nil {
		t.Fatalf("bad JSON %q: %v", got.body, err)
	}
	if len(body.Points) != 1 || !reflectEqualPoint(body.Points[0], point) {
		t.Fatalf("points = %+v, want %+v", body.Points, point)
	}
	if strings.Contains(string(got.body), "secret-token-xyz") {
		t.Fatalf("token in request body: %s", got.body)
	}
}

func TestHTTPSinkOmitsAuthorizationWithoutToken(t *testing.T) {
	srv, ch := captureServer(t, http.StatusOK, `{"status":"ok"}`)
	sink, err := NewHTTPSink(srv.URL, "priors", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Upsert(context.Background(), []Point{{ID: "p1", Vector: []float32{1}, Payload: map[string]any{"lesson": "x"}}}); err != nil {
		t.Fatal(err)
	}
	if got := (<-ch).auth; got != "" {
		t.Fatalf("authorization = %q, want empty", got)
	}
}

func TestHTTPSinkRedactsTokenFromErrorsAndFormatting(t *testing.T) {
	srv, _ := captureServer(t, http.StatusServiceUnavailable, "upsert refused for secret-token-xyz")
	sink, err := NewHTTPSink(srv.URL, "priors", "secret-token-xyz")
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Upsert(context.Background(), []Point{{ID: "p1", Vector: []float32{1}}})
	if err == nil {
		t.Fatal("non-success status accepted")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("error missing status: %v", err)
	}
	if strings.Contains(err.Error(), "secret-token-xyz") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("token leaked in error: %v", err)
	}
	for _, formatted := range []string{fmt.Sprintf("%+v", sink), fmt.Sprintf("%v", sink)} {
		if strings.Contains(formatted, "secret-token-xyz") {
			t.Fatalf("token leaked in formatting: %s", formatted)
		}
	}
}

func TestHTTPSinkSupportsEndpointPathPrefixAndTrailingSlash(t *testing.T) {
	srv, ch := captureServer(t, http.StatusOK, `{"status":"ok"}`)
	sink, err := NewHTTPSink(srv.URL+"/base/", "priors", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Upsert(context.Background(), []Point{{ID: "p1", Vector: []float32{1}}}); err != nil {
		t.Fatal(err)
	}
	if got := (<-ch).path; got != "/base/collections/priors/points/upsert" {
		t.Fatalf("path = %q", got)
	}
}

func TestHTTPSinkRejectsUnsafeEndpointOrCollection(t *testing.T) {
	endpoints := []string{
		"", "not-a-url", "ftp://example.com", "http://", "://bad",
		"http://example.com?token=secret", "http://user:pass@example.com", "http://example.com/#frag",
	}
	for _, endpoint := range endpoints {
		t.Run("endpoint "+endpoint, func(t *testing.T) {
			if _, err := NewHTTPSink(endpoint, "priors", ""); err == nil {
				t.Fatalf("accepted endpoint %q", endpoint)
			}
		})
	}
	for _, collection := range []string{"", "a/b", "a?b", "a b", "../x"} {
		t.Run("collection "+collection, func(t *testing.T) {
			if _, err := NewHTTPSink("http://example.com", collection, ""); err == nil {
				t.Fatalf("accepted collection %q", collection)
			}
		})
	}
}

func TestHTTPSinkSkipsEmptyUpsert(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	sink, err := NewHTTPSink(srv.URL, "priors", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Upsert(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("HTTP calls = %d, want 0", got)
	}
}

func TestHTTPSinkHonoursCancelledContext(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	sink, err := NewHTTPSink(srv.URL, "priors", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sink.Upsert(ctx, []Point{{ID: "p1", Vector: []float32{1}}}); err == nil {
		t.Fatal("cancelled context accepted")
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("HTTP calls = %d, want 0", got)
	}
}

func reflectEqualPoint(a, b Point) bool {
	if a.ID != b.ID {
		return false
	}
	if len(a.Vector) != len(b.Vector) {
		return false
	}
	for i := range a.Vector {
		if a.Vector[i] != b.Vector[i] {
			return false
		}
	}
	if len(a.Payload) != len(b.Payload) {
		return false
	}
	for k, v := range a.Payload {
		if b.Payload[k] != v {
			return false
		}
	}
	return true
}
