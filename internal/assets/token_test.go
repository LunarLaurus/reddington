package assets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// recorder remembers the Authorization header of every request it served.
type recorder struct {
	mu   sync.Mutex
	auth []string
}

func (r *recorder) note(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auth = append(r.auth, req.Header.Get("Authorization"))
}

func (r *recorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auth...)
}

const testSecret = "s3cr3t-value-123"

func tokenEnv(name string) func(string) string {
	return func(key string) string {
		if key == name {
			return testSecret
		}
		return ""
	}
}

func tokenManifest(url string, payload []byte, scheme string) AssetManifest {
	return AssetManifest{
		Name: "private.bin", URL: url, SHA256: sha256Hex(payload), Size: int64(len(payload)),
		TokenEnv: "REDDINGTON_ASSET_FORGE_TOKEN", TokenScheme: scheme,
	}
}

func TestTokenIsSentToTheOriginalHostAndFollowsSameHostRedirects(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("private archive bytes")
	var rec recorder
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.note(r)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	for _, tc := range []struct{ scheme, header string }{
		{"", "token " + testSecret},
		{"token", "token " + testSecret},
		{"bearer", "Bearer " + testSecret},
	} {
		rec.mu.Lock()
		rec.auth = nil
		rec.mu.Unlock()
		inst := Installer{App: "reddington-token-same-" + tc.scheme, Fetcher: HTTPFetcher{Client: srv.Client()},
			Getenv: tokenEnv("REDDINGTON_ASSET_FORGE_TOKEN")}
		if _, err := inst.Install(context.Background(), "p", "h", tokenManifest(srv.URL+"/start", payload, tc.scheme)); err != nil {
			t.Fatalf("scheme %q: %v", tc.scheme, err)
		}
		got := rec.seen()
		if len(got) != 2 || got[0] != tc.header || got[1] != tc.header {
			t.Fatalf("scheme %q: Authorization headers %q, want two of %q", tc.scheme, got, tc.header)
		}
	}
}

func TestTokenIsNotForwardedAcrossHosts(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("served by another host")
	var other recorder
	otherSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.note(r)
		_, _ = w.Write(payload)
	}))
	defer otherSrv.Close()
	var origin recorder
	originSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.note(r)
		http.Redirect(w, r, otherSrv.URL+"/object", http.StatusTemporaryRedirect)
	}))
	defer originSrv.Close()

	// Two test servers on 127.0.0.1 differ by port, which is a different host
	// for this purpose: the token must stay with the origin.
	inst := Installer{App: "reddington-token-cross", Fetcher: HTTPFetcher{Client: originSrv.Client()},
		Getenv: tokenEnv("REDDINGTON_ASSET_FORGE_TOKEN")}
	if _, err := inst.Install(context.Background(), "p", "h", tokenManifest(originSrv.URL+"/file", payload, "bearer")); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := origin.seen(); len(got) != 1 || got[0] != "Bearer "+testSecret {
		t.Fatalf("origin saw %q", got)
	}
	if got := other.seen(); len(got) != 1 || got[0] != "" {
		t.Fatalf("the other host saw Authorization %q; the token must not be forwarded", got)
	}
}

func TestTokenIsDroppedOnRedirectToPlainHTTP(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("downgraded")
	var plain recorder
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain.note(r)
		_, _ = w.Write(payload)
	}))
	defer plainSrv.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL+"/x", http.StatusFound)
	}))
	defer srv.Close()
	inst := Installer{App: "reddington-token-downgrade", Fetcher: HTTPFetcher{Client: srv.Client()},
		Getenv: tokenEnv("REDDINGTON_ASSET_FORGE_TOKEN")}
	if _, err := inst.Install(context.Background(), "p", "h", tokenManifest(srv.URL+"/x", payload, "")); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := plain.seen(); len(got) != 1 || got[0] != "" {
		t.Fatalf("plain http host saw Authorization %q", got)
	}
}

func TestTokenIsNeverSentOverPlainHTTP(t *testing.T) {
	var rec recorder
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.note(r)
	}))
	defer srv.Close()
	_, err := HTTPFetcher{}.OpenWithToken(context.Background(), srv.URL+"/x", "token", testSecret)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("want a refusal that mentions https, got %v", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("error repeats the token: %v", err)
	}
	if len(rec.seen()) != 0 {
		t.Fatalf("the server received %d requests", len(rec.seen()))
	}
}

func TestPublicLinkSendsNoAuthorization(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("public")
	var rec recorder
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.note(r)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	m := AssetManifest{Name: "pub.bin", URL: srv.URL + "/pub.bin", SHA256: sha256Hex(payload), Size: int64(len(payload))}
	inst := Installer{App: "reddington-token-public", Fetcher: HTTPFetcher{Client: srv.Client()},
		Getenv: func(string) string { t.Fatal("the environment must not be read without a token_env"); return "" }}
	if _, err := inst.Install(context.Background(), "p", "h", m); err != nil {
		t.Fatal(err)
	}
	if got := rec.seen(); len(got) != 1 || got[0] != "" {
		t.Fatalf("Authorization sent on a public link: %q", got)
	}
}

func TestMissingTokenNamesTheVariableNotAValue(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("x")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	inst := Installer{App: "reddington-token-missing", Fetcher: HTTPFetcher{Client: srv.Client()},
		Getenv: func(string) string { return "" }}
	_, err := inst.Install(context.Background(), "p", "h", tokenManifest(srv.URL+"/x", payload, ""))
	if err == nil || !strings.Contains(err.Error(), "REDDINGTON_ASSET_FORGE_TOKEN") {
		t.Fatalf("want an error naming FORGE_TOKEN, got %v", err)
	}
}

func TestRejectedTokenDoesNotAppearInErrors(t *testing.T) {
	setTestDataEnv(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad credentials for "+r.Header.Get("Authorization"), http.StatusUnauthorized)
	}))
	defer srv.Close()
	inst := Installer{App: "reddington-token-denied", Fetcher: HTTPFetcher{Client: srv.Client()},
		Getenv: tokenEnv("REDDINGTON_ASSET_FORGE_TOKEN"), Retries: 1}
	_, err := inst.Install(context.Background(), "p", "h", tokenManifest(srv.URL+"/x", []byte("x"), ""))
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want a 401 error, got %v", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("error repeats the token: %v", err)
	}
}

func TestTokenIsNotGivenToFetchersThatCannotUseIt(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("offline")
	f := &memFetcher{data: payload}
	inst := Installer{App: "reddington-token-offline", Fetcher: f,
		Getenv: func(string) string { t.Fatal("an offline fetcher must not read the token"); return "" }}
	if _, err := inst.Install(context.Background(), "p", "h", tokenManifest("https://x.invalid/a", payload, "")); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectLimitStillApplies(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/again", http.StatusFound)
	}))
	defer srv.Close()
	body, err := HTTPFetcher{Client: srv.Client()}.OpenWithToken(context.Background(), srv.URL+"/x", "", testSecret)
	if err == nil {
		_ = body.Close()
		t.Fatal("an endless redirect loop must fail")
	}
	if !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("error %v does not mention redirects", err)
	}
}

func TestPublicLinkFollowsCrossHostRedirectWithoutAuthorization(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("stored on a storage host")
	var storage recorder
	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storage.note(r)
		_, _ = w.Write(payload)
	}))
	defer storageSrv.Close()
	var front recorder
	frontSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		front.note(r)
		http.Redirect(w, r, storageSrv.URL+"/item", http.StatusFound)
	}))
	defer frontSrv.Close()
	m := AssetManifest{Name: "pub.bin", URL: frontSrv.URL + "/download/pub.bin", SHA256: sha256Hex(payload), Size: int64(len(payload))}
	inst := Installer{App: "reddington-token-public-cross", Fetcher: HTTPFetcher{Client: frontSrv.Client()}}
	if _, err := inst.Install(context.Background(), "p", "h", m); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := front.seen(); len(got) != 1 || got[0] != "" {
		t.Fatalf("front saw %q", got)
	}
	if got := storage.seen(); len(got) != 1 || got[0] != "" {
		t.Fatalf("storage saw %q", got)
	}
}

func TestTokenDropIsStickyWhenTheChainReturnsToTheOrigin(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("round trip")
	var origin recorder
	var originSrv, otherSrv *httptest.Server
	otherSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, originSrv.URL+"/back", http.StatusFound)
	}))
	defer otherSrv.Close()
	originSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.note(r)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, otherSrv.URL+"/hop", http.StatusFound)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer originSrv.Close()
	inst := Installer{App: "reddington-token-sticky", Fetcher: HTTPFetcher{Client: originSrv.Client()},
		Getenv: tokenEnv("REDDINGTON_ASSET_FORGE_TOKEN")}
	if _, err := inst.Install(context.Background(), "p", "h", tokenManifest(originSrv.URL+"/start", payload, "")); err != nil {
		t.Fatalf("Install: %v", err)
	}
	got := origin.seen()
	if len(got) != 2 || got[0] != "token "+testSecret || got[1] != "" {
		t.Fatalf("origin saw %q: the token must not come back after leaving the origin", got)
	}
}
