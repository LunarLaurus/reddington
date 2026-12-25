package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"reddington/internal/platform"
	"reddington/internal/server"
)

func TestConnectNeedsAServerAProjectAndALabel(t *testing.T) {
	for name, args := range map[string][]string{
		"nothing":      {},
		"no project":   {"--server", "https://c.example", "--label", "x"},
		"no label":     {"--server", "https://c.example", "--project", "p"},
		"no server":    {"--project", "p", "--label", "x"},
		"a bad server": {"--server", "ftp://c.example", "--project", "p", "--label", "x"},
		"a long label": {"--server", "https://c.example", "--project", "p", "--label", strings.Repeat("x", 65)},
	} {
		var out, errw bytes.Buffer
		if code := runConnect(context.Background(), args, &out, &errw, platform.NewFakeKeyring()); code != 2 {
			t.Errorf("%s: exit %d, want 2 (%s)", name, code, errw.String())
		}
	}
}

func TestConnectEndToEndWithARealServer(t *testing.T) {
	ppub, _, _ := ed25519.GenerateKey(nil)
	signer, _ := server.GenerateSigner()
	srv, err := server.New(server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(),
		Projects: []server.ProjectConfig{{
			ProjectID: "ww", ConfigHash: strings.Repeat("a", 64), HashVersion: 2, Repo: "https://example.com/ww", BaseCommit: strings.Repeat("b", 40),
			PublicKey: base64.StdEncoding.EncodeToString(ppub),
		}},
	}, server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const token = "0123456789abcdef0123456789abcdef"
	go func() { // the operator
		for i := 0; i < 400; i++ {
			time.Sleep(10 * time.Millisecond)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/admin/connections", nil)
			req.RemoteAddr = "127.0.0.1:1"
			req.Header.Set("Authorization", "Bearer "+token)
			srv.AdminHandler(token).ServeHTTP(rec, req)
			var list struct {
				Pending []server.PendingView `json:"pending"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &list)
			if len(list.Pending) == 0 {
				continue
			}
			body, _ := json.Marshal(map[string]string{"code": list.Pending[0].Code, "fingerprint": list.Pending[0].Fingerprint})
			req = httptest.NewRequest(http.MethodPost, "/admin/approve", bytes.NewReader(body))
			req.RemoteAddr = "127.0.0.1:1"
			req.Header.Set("Authorization", "Bearer "+token)
			srv.AdminHandler(token).ServeHTTP(httptest.NewRecorder(), req)
			return
		}
	}()
	ring := platform.NewFakeKeyring()
	var out, errw bytes.Buffer
	code := runConnect(context.Background(), []string{"--server", ts.URL, "--project", "ww", "--label", "ada", "--poll-every", "10ms"}, &out, &errw, ring)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "Approved") || !strings.Contains(out.String(), "reddington-server approve") {
		t.Fatalf("output:\n%s", out.String())
	}
}
