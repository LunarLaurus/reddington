package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"reddington/internal/kit"
	"reddington/internal/server"
	"reddington/internal/trusted"
	"reddington/internal/worker"
)

func (h *harness) getText(t *testing.T, path string, header ...string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.httpServer.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := h.httpServer.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

// TestTheAgentKitFollowsTheWorkDone serves a func-bytes project's kit from the real server, lets a worker submit matching
// rows through the normal flow, and checks that the page and its version moved with that work.
func TestTheAgentKitFollowsTheWorkDone(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	source := kit.NewSource(nil)
	h := newHarness(t, server.WithKit(source))
	source.SetLedger(h.srv)
	f := newFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand)
	if err := source.Add(f.projectID, f.cfgPath, f.decl.ConfigHash); err != nil {
		t.Fatalf("kit source: %v", err)
	}
	path := "/agents.md?project=" + f.projectID

	code, before, hdr := h.getText(t, path)
	if code != http.StatusOK || !strings.Contains(before, "Progress: 0 functions verified (0 bytes), 0 claimed and awaiting the trusted verifier, 1 open") ||
		!strings.Contains(before, "# Contribute to "+f.projectID) {
		t.Fatalf("GET /agents.md = %d\n%s", code, before)
	}
	versionBefore := strings.Trim(hdr.Get("ETag"), `"`)
	var v struct{ Version string }
	_, body, _ := h.getText(t, "/kit/version?project="+f.projectID)
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.Version != versionBefore || versionBefore == "" {
		t.Fatalf("GET /kit/version = %s (%v), ETag %q", body, err, versionBefore)
	}
	if code, _, _ := h.getText(t, path, "If-None-Match", `"`+versionBefore+`"`); code != http.StatusNotModified {
		t.Fatalf("an unchanged kit answered %d, want 304", code)
	}

	res, err := worker.Run(context.Background(), f.options("flags"))
	if err != nil || !res.Submitted || len(res.MatchKeys) == 0 {
		t.Fatalf("worker.Run: %v (submitted %v, matches %d)", err, res.Submitted, len(res.MatchKeys))
	}

	code, after, hdr := h.getText(t, path, "If-None-Match", `"`+versionBefore+`"`)
	versionAfter := strings.Trim(hdr.Get("ETag"), `"`)
	if code != http.StatusOK || versionAfter == versionBefore ||
		!strings.Contains(after, "Progress: 0 functions verified (0 bytes), 1 claimed and awaiting the trusted verifier, 1 open") {
		t.Fatalf("after the work (a claim closes nothing): %d, version changed %v\n%s", code, versionAfter != versionBefore, after)
	}

	// Only the trusted verifier's confirmation closes the function: a contributor-signed one is refused.
	contributor, err := worker.ParseSeed(f.seed)
	if err != nil {
		t.Fatal(err)
	}
	row := res.Rows[0]
	for _, r := range res.Rows {
		if r.Key == res.MatchKeys[0] {
			row = r
		}
	}
	forged := &trusted.ServerVerifiedSink{ServerURL: h.httpServer.URL, Key: contributor, Client: h.httpServer.Client()}
	if err := forged.SubmitVerified(f.projectID, f.decl.ConfigHash, fbFunction, 6, row); err == nil {
		t.Fatal("the contributor closed a function with their own signature")
	}
	if _, still, _ := h.getText(t, path); !strings.Contains(still, "0 functions verified") {
		t.Fatal("a refused confirmation changed the page")
	}
	verifier := &trusted.ServerVerifiedSink{ServerURL: h.httpServer.URL, Key: f.verifierKey, Client: h.httpServer.Client()}
	if err := verifier.SubmitVerified(f.projectID, f.decl.ConfigHash, fbFunction, 6, row); err != nil {
		t.Fatalf("the verifier's confirmation: %v", err)
	}
	_, closed, hdr2 := h.getText(t, path)
	if !strings.Contains(closed, "Progress: 1 functions verified (6 bytes), 0 claimed and awaiting the trusted verifier, 0 open") ||
		strings.Trim(hdr2.Get("ETag"), `"`) == versionAfter {
		t.Fatalf("after the verifier:\n%s", closed)
	}
	_, body, _ = h.getText(t, "/kit/version?project="+f.projectID)
	if versionClosed := strings.Trim(hdr2.Get("ETag"), `"`); !strings.Contains(body, versionClosed) {
		t.Fatalf("GET /kit/version = %s, want version %s", body, versionClosed)
	}
	if code, _, _ := h.getText(t, "/agents.md?project=nobody"); code != http.StatusNotFound {
		t.Fatalf("an unknown project answered %d", code)
	}
}
