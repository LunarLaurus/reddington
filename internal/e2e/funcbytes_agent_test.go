package e2e

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/kit"
	"reddington/internal/mcp"
	"reddington/internal/protocol"
	"reddington/internal/server"
	"reddington/internal/treescope"
	"reddington/internal/worker"
)

// TestAnAgentDrivesAFunctionThroughTheBridge runs the six agent tools of the MCP bridge against the real server: it reads the
// bands and the packet, claims the function, gives it back with a reason, claims it again, submits a claimed match signed by
// the contributor key, and the kit, the bands and the packet show every step.
func TestAnAgentDrivesAFunctionThroughTheBridge(t *testing.T) {
	source := kit.NewSource(nil)
	h := newHarness(t, server.WithKit(source), server.WithFunctions(source))
	source.SetLedger(h.srv)
	f := newFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand)
	if err := source.Add(f.projectID, f.cfgPath, f.decl.ConfigHash); err != nil {
		t.Fatal(err)
	}
	bridge := &mcp.HTTPBackend{
		Client: h.httpServer.Client(), ServerURL: h.httpServer.URL, Identity: "ada@example.com",
		Keys: worker.ExplicitKey{Seed: f.seed},
		// The bridge's pinned key: the manifest a submission is scored with is verified with it.
		ServerKey: h.signer.PublicKey(),
		Scoring: &mcp.Scoring{
			TreeDir: f.treeDir,
			Base:    func(source string) (map[string][]byte, error) { return treescope.Load(f.treeDir, source) },
			Scorer: func(_, function string, run protocol.RunData) (mcp.Scorer, error) {
				if run.Functions != f.functionsSHA256 {
					t.Errorf("the bridge scored with the digest %q, the coordinator serves %q", run.Functions, f.functionsSHA256)
				}
				return worker.NewFuncBytesScorer(f.decl.Config, worker.Options{
					Function: function, Target: f.target, CompilerDir: f.compilerDir, FunctionsFile: f.functions,
				}, run)
			},
		},
	}
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		out, err := bridge.Call(tool, args)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		return out
	}
	asJSON := func(v any) string { b, _ := json.Marshal(v); return string(b) }

	bands := asJSON(call("list_bands", map[string]any{"project": f.projectID}))
	if !strings.Contains(bands, `"label":"1-16"`) || !strings.Contains(bands, `"open":1`) || !strings.Contains(bands, `"claimed":0`) {
		t.Fatalf("bands = %s", bands)
	}
	packet := asJSON(call("packet", map[string]any{"project": f.projectID, "function": fbFunction}))
	for _, want := range []string{`"address":"0x00401000"`, `"size":6`, `"source":"` + fbSource + `"`, `"untrusted_hints":[]`} {
		if !strings.Contains(packet, want) {
			t.Errorf("packet lacks %s: %s", want, packet)
		}
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(packet), &fields); err != nil {
		t.Fatal(err)
	}
	for key := range fields { // a packet names the function; it never holds bytes or disassembly
		switch key {
		case "project", "function", "source", "address", "size", "flags", "symbol", "gate", "rules", "untrusted_hints":
		default:
			t.Errorf("a packet carries the unexpected field %q", key)
		}
	}

	lease := call("claim", map[string]any{"project": f.projectID, "function": fbFunction})
	leaseID := lease["lease"].(protocol.Lease).ID
	if !strings.Contains(asJSON(call("list_bands", map[string]any{"project": f.projectID})), `"claimed":1`) {
		t.Fatal("the claim does not show in the bands")
	}
	call("giveup", map[string]any{"project": f.projectID, "function": fbFunction, "lease_id": leaseID, "reason": "stuck on the call thunk"})
	if p := asJSON(call("packet", map[string]any{"project": f.projectID, "function": fbFunction})); !strings.Contains(p, "stuck on the call thunk") {
		t.Fatalf("the giveup is not a hint: %s", p)
	}

	// The agent writes its source at the path the packet named: "int b" before "int a" is what the stub compiler reproduces.
	written := strings.Replace(fbSourceText, "  int a = 1;\n  int b = 2;\n", "  int b = 2;\n  int a = 1;\n", 1)
	if err := os.WriteFile(filepath.Join(f.treeDir, filepath.FromSlash(fbSource)), []byte(written), 0o600); err != nil {
		t.Fatal(err)
	}
	lease = call("claim", map[string]any{"project": f.projectID, "function": fbFunction})
	leaseID = lease["lease"].(protocol.Lease).ID
	// The outcome the agent says is ignored: the scorer runs the pinned gate on the file and its answer is the row.
	submitted := call("submit", map[string]any{"project": f.projectID, "function": fbFunction, "lease_id": leaseID, "outcome": "scored"})
	if submitted["accepted"] != 1 || submitted["outcome"] != "match" {
		t.Fatalf("submit = %v", submitted)
	}
	if !strings.Contains(asJSON(call("status", map[string]any{})), leaseID) {
		t.Error("status does not list the held lease")
	}

	code, page, _ := h.getText(t, "/agents.md?project="+f.projectID)
	if code != http.StatusOK || !strings.Contains(page, "Progress: 0 functions verified (0 bytes), 1 claimed and awaiting the trusted verifier, 1 open") {
		t.Fatalf("the kit after the submit: %d\n%s", code, page)
	}
	if !strings.Contains(asJSON(call("list_bands", map[string]any{"project": f.projectID})), `"claimed":1`) {
		t.Error("the match does not show in the bands")
	}
}
