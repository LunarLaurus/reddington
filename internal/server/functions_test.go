package server

import (
	"net/http"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

type fakeFunctions struct {
	bands   map[string]protocol.Bands
	packets map[string]protocol.Packet // project + "/" + function
}

func (f fakeFunctions) Bands(project string) (protocol.Bands, bool) {
	b, ok := f.bands[project]
	return b, ok
}

func (f fakeFunctions) Packet(project, function string) (protocol.Packet, bool) {
	p, ok := f.packets[project+"/"+function]
	return p, ok
}

func functionsFixture(t *testing.T, src FunctionSource) *fixture {
	t.Helper()
	f := newFixture(t)
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60},
		WithSigner(mustSigner(t)), WithFunctions(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Register(f.projectID, f.configHash, f.repo, f.baseCommit, f.contributorPub); err != nil {
		t.Fatal(err)
	}
	f.srv = srv
	f.signer = srv.signer
	return f
}

func TestBandsEndpoint(t *testing.T) {
	want := protocol.Bands{Project: "project-a", Bands: []protocol.Band{{Label: "65-256", Min: 65, Max: 256, Total: 3, Open: 3}}}
	f := functionsFixture(t, fakeFunctions{bands: map[string]protocol.Bands{"project-a": want}})
	rec := f.get(t, "/bands?project=project-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"label":"65-256"`) {
		t.Fatalf("GET /bands = %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.get(t, "/bands"); rec.Code != http.StatusBadRequest {
		t.Errorf("no project: %d", rec.Code)
	}
	if rec := f.get(t, "/bands?project=nobody"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown project: %d", rec.Code)
	}
}

func TestBandsAndPacketDoNotExistWithoutAFunctionSource(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/bands?project=project-a", "/packet?project=project-a&function=fn_a"} {
		if rec := f.get(t, path); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
}

func TestPacketEndpoint(t *testing.T) {
	pk := protocol.Packet{Project: "project-a", Function: "fn_a", Source: "src/fn_a.cpp", Address: "0x00401000", Size: 6, Flags: "-3 -O1"}
	f := functionsFixture(t, fakeFunctions{packets: map[string]protocol.Packet{"project-a/fn_a": pk}})
	rec := f.get(t, "/packet?project=project-a&function=fn_a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"address":"0x00401000"`) || !strings.Contains(rec.Body.String(), `"source":"src/fn_a.cpp"`) {
		t.Fatalf("GET /packet = %d %s", rec.Code, rec.Body.String())
	}
	for path, want := range map[string]int{
		"/packet?project=project-a":                 http.StatusBadRequest,
		"/packet?function=fn_a":                     http.StatusBadRequest,
		"/packet?project=project-a&function=../etc": http.StatusBadRequest,
		"/packet?project=project-a&function=fn_zz":  http.StatusNotFound,
		"/packet?project=nobody&function=fn_a":      http.StatusNotFound,
	} {
		if rec := f.get(t, path); rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}

func TestPacketsAreServedAsJSON(t *testing.T) {
	f := functionsFixture(t, fakeFunctions{packets: map[string]protocol.Packet{"project-a/fn_a": {Project: "project-a", Function: "fn_a"}}})
	rec := f.get(t, "/packet?project=project-a&function=fn_a")
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
}
