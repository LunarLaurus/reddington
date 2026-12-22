package prbot

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/platform"
)

// fakeToken is a test-only dummy. No real credential belongs in this package.
const fakeToken = "fake-pr-token-9f3a1c"

type capturedRequest struct {
	method      string
	path        string
	rawPath     string
	auth        string
	contentType string
	accept      string
	userAgent   string
	body        string
}

func TestHTTPCreatorPostsExactRequest(t *testing.T) {
	requests := make(chan capturedRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- capturedRequest{
			method:      r.Method,
			path:        r.URL.Path,
			rawPath:     r.URL.RawPath,
			auth:        r.Header.Get("Authorization"),
			contentType: r.Header.Get("Content-Type"),
			accept:      r.Header.Get("Accept"),
			userAgent:   r.Header.Get("User-Agent"),
			body:        string(body),
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"html_url":"https://gitea.example.test/acme/widgets/pulls/7","number":7,"state":"open"}`)
	}))
	defer srv.Close()

	c, err := NewHTTPCreator(srv.URL, fakeToken)
	if err != nil {
		t.Fatal(err)
	}
	c.Client = srv.Client()

	got, err := c.Create(context.Background(), validCreateOptions())
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "https://gitea.example.test/acme/widgets/pulls/7" || got.Number != 7 {
		t.Fatalf("result = %+v", got)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), fakeToken) {
		t.Fatal("token leaked into result")
	}

	req := <-requests
	if req.method != http.MethodPost {
		t.Errorf("method = %q", req.method)
	}
	if req.path != "/repos/acme/widgets/pulls" {
		t.Errorf("path = %q", req.path)
	}
	if req.rawPath != "" {
		t.Errorf("unexpected raw path %q", req.rawPath)
	}
	if req.auth != "Bearer "+fakeToken {
		t.Errorf("authorization = %q", req.auth)
	}
	if req.contentType != "application/json" {
		t.Errorf("content type = %q", req.contentType)
	}
	if req.accept != "application/json" {
		t.Errorf("accept = %q", req.accept)
	}
	if req.userAgent == "" || strings.Contains(req.userAgent, fakeToken) {
		t.Errorf("user agent = %q", req.userAgent)
	}
	const wantBody = `{"title":"Verified decomp fix","head":"ada:verified-fix","base":"main","body":"Attributed body line 1\nline 2"}`
	if req.body != wantBody {
		t.Errorf("body = %q, want %q", req.body, wantBody)
	}
}

func TestHTTPCreatorNon2xxErrorOmitsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		fmt.Fprintf(w, `{"message":"token %s rejected"}`, fakeToken)
	}))
	defer srv.Close()

	c, err := NewHTTPCreator(srv.URL, fakeToken)
	if err != nil {
		t.Fatal(err)
	}
	c.Client = srv.Client()

	got, err := c.Create(context.Background(), validCreateOptions())
	if err == nil {
		t.Fatal("non-2xx response accepted")
	}
	if !strings.Contains(err.Error(), "422") {
		t.Fatalf("unclear error: %v", err)
	}
	if strings.Contains(err.Error(), fakeToken) {
		t.Fatalf("token leaked into error: %v", err)
	}
	if got != (CreateResult{}) {
		t.Fatalf("non-2xx returned a result: %+v", got)
	}
}

func TestHTTPCreatorInvalidRepoSendsNoRequest(t *testing.T) {
	requests := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests <- struct{}{}
	}))
	defer srv.Close()

	c, err := NewHTTPCreator(srv.URL, fakeToken)
	if err != nil {
		t.Fatal(err)
	}
	c.Client = srv.Client()

	opts := validCreateOptions()
	opts.Repo = "../widgets"
	if got, err := c.Create(context.Background(), opts); err == nil || got != (CreateResult{}) {
		t.Fatalf("invalid repo: result %+v, err %v", got, err)
	}
	select {
	case <-requests:
		t.Fatal("request sent for invalid repo")
	default:
	}
}

func TestNewHTTPCreatorRejectsUnsafeInputs(t *testing.T) {
	for _, token := range []string{"", " \t ", "bad\ntoken", fakeToken + "\r\ninjected"} {
		if _, err := NewHTTPCreator("https://api.github.com", token); err == nil {
			t.Errorf("token %q accepted", token)
		}
	}
	for _, base := range []string{
		"", "ftp://example.test", "https://", "http://example.test/api/v1",
		"https://user:password@example.test", "https://api.github.com?x=1",
	} {
		if _, err := NewHTTPCreator(base, fakeToken); err == nil {
			t.Errorf("base url %q accepted", base)
		} else if strings.Contains(err.Error(), fakeToken) {
			t.Errorf("token leaked into base url error: %v", err)
		}
	}
}

func TestHTTPCreatorRejectsMalformedResponse(t *testing.T) {
	for _, payload := range []string{
		`{"html_url":"https://example.test/pulls/1","number":`,               // truncated, echoes nothing
		`{"number":7,"html_url":"` + fakeToken + `/leak",`,                   // server echoes the token
		`{"html_url":"https://example.test/` + fakeToken + `/7","number":7}`, // echoed token in a valid response
		`{"html_url":"https://example.test/pulls/1"}`,                        // missing number
		`{"number":7}`, // missing html_url
		`{"html_url":"https://example.test/pulls/1","number":0}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, payload)
		}))
		c, err := NewHTTPCreator(srv.URL, fakeToken)
		if err != nil {
			t.Fatal(err)
		}
		c.Client = srv.Client()
		got, err := c.Create(context.Background(), validCreateOptions())
		srv.Close()
		if err == nil {
			t.Errorf("payload %q accepted: %+v", payload, got)
			continue
		}
		if got != (CreateResult{}) {
			t.Errorf("payload %q returned a result: %+v", payload, got)
		}
		if strings.Contains(err.Error(), fakeToken) {
			t.Errorf("payload %q leaked token into error: %v", payload, err)
		}
	}
}

func TestTokenFromKeyring(t *testing.T) {
	k := platform.NewFakeKeyring()
	if err := k.Set("reddington", "prbot", fakeToken); err != nil {
		t.Fatal(err)
	}
	got, err := TokenFromKeyring(k, "reddington", "prbot")
	if err != nil {
		t.Fatal(err)
	}
	if got != fakeToken {
		t.Fatalf("token = %q", got)
	}

	if got, err := TokenFromKeyring(k, "reddington", "absent"); err == nil || got != "" {
		t.Fatalf("absent token: got %q, err %v", got, err)
	}
	if _, err := TokenFromKeyring(nil, "reddington", "prbot"); err == nil {
		t.Fatal("nil keyring accepted")
	}
	for _, service := range []string{"", " "} {
		if _, err := TokenFromKeyring(k, service, "prbot"); err == nil {
			t.Errorf("empty service %q accepted", service)
		}
	}
	if _, err := TokenFromKeyring(k, "reddington", ""); err == nil {
		t.Fatal("empty keyring user accepted")
	}
}

func TestTokenFromKeyringRejectsControlCharacters(t *testing.T) {
	k := platform.NewFakeKeyring()
	bad := "fake-token\nX-Injected: yes"
	if err := k.Set("reddington", "prbot", bad); err != nil {
		t.Fatal(err)
	}
	got, err := TokenFromKeyring(k, "reddington", "prbot")
	if err == nil {
		t.Fatalf("control-character token accepted: %q", got)
	}
	if got != "" {
		t.Fatalf("rejected token returned: %q", got)
	}
	if strings.Contains(err.Error(), bad) {
		t.Fatalf("token leaked into error: %v", err)
	}
}

func TestHTTPCreatorFailsClosedWithoutKeyringToken(t *testing.T) {
	k := platform.NewFakeKeyring()
	token, err := TokenFromKeyring(k, "reddington", "prbot")
	if err == nil || token != "" {
		t.Fatalf("missing keyring token: got %q, err %v", token, err)
	}
	if _, err := NewHTTPCreator("https://api.github.com", token); err == nil {
		t.Fatal("empty runtime token accepted by constructor")
	}
}
