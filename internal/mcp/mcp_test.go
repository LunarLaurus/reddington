package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

type fakeBackend struct {
	calls []string
}

func (f *fakeBackend) Call(name string, args map[string]any) (map[string]any, error) {
	f.calls = append(f.calls, name)
	return map[string]any{"tool": name, "args": args}, nil
}

func request(t *testing.T, method string, params any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestToolsListIncludesOnlyAllowedTools(t *testing.T) {
	backend := &fakeBackend{}
	s := New(backend, 1024)
	out := s.HandleLine(request(t, "tools/list", nil))
	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	want := []string{"list_projects", "read_manifest", "get_metrics", "recall_prior", "claim_job", "submit_candidate", "check_status",
		"status", "list_bands", "claim", "packet", "submit", "giveup"}
	if len(resp.Result.Tools) != len(want) {
		t.Fatalf("tools = %d, want %d: %s", len(resp.Result.Tools), len(want), out)
	}
	for i, tool := range resp.Result.Tools {
		if tool.Name != want[i] {
			t.Fatalf("tool %d = %q, want %q", i, tool.Name, want[i])
		}
	}
}

func TestToolsCallDispatches(t *testing.T) {
	backend := &fakeBackend{}
	s := New(backend, 4096)
	out := s.HandleLine(request(t, "tools/call", map[string]any{"name": "get_metrics", "arguments": map[string]any{"project": "bh"}}))
	if !strings.Contains(out, `"tool":"get_metrics"`) {
		t.Fatalf("unexpected response: %s", out)
	}
	if len(backend.calls) != 1 || backend.calls[0] != "get_metrics" {
		t.Fatalf("backend calls = %v", backend.calls)
	}
}

func TestUnknownToolIsRejected(t *testing.T) {
	backend := &fakeBackend{}
	s := New(backend, 4096)
	out := s.HandleLine(request(t, "tools/call", map[string]any{"name": "open_shell", "arguments": map[string]any{}}))
	var resp struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error.Code == 0 {
		t.Fatalf("no error returned: %s", out)
	}
	if len(backend.calls) != 0 {
		t.Fatal("unknown tool reached backend")
	}
}

func TestOutputIsCapped(t *testing.T) {
	backend := &fakeBackend{}
	s := New(backend, 64)
	out := s.HandleLine(request(t, "tools/call", map[string]any{"name": "check_status", "arguments": map[string]any{}}))
	if len(out) > 200 {
		t.Fatalf("output not capped: %d bytes", len(out))
	}
}

func TestMalformedRequestReturnsParseError(t *testing.T) {
	s := New(&fakeBackend{}, 4096)
	out := s.HandleLine("this is not json")
	if !strings.Contains(out, `"error"`) {
		t.Fatalf("no error for malformed input: %s", out)
	}
}

func TestNoCredentialFieldInToolArguments(t *testing.T) {
	backend := &fakeBackend{}
	s := New(backend, 4096)
	out := s.HandleLine(request(t, "tools/call", map[string]any{"name": "claim_job", "arguments": map[string]any{"token": "ghp_secret"}}))
	if strings.Contains(out, "ghp_secret") {
		t.Fatalf("credential echoed in response: %s", out)
	}
}
