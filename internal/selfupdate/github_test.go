package selfupdate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/releasesign"
)

// ghRelease is what the fake GitHub serves: the assets of one tag.
type ghRelease struct {
	tag   string
	files map[string][]byte
	paths []string
}

func newGitHub(t *testing.T, r *ghRelease) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	serve := func(w http.ResponseWriter, req *http.Request) {
		r.paths = append(r.paths, req.URL.Path)
		type a struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}
		var assets []a
		for name := range r.files {
			assets = append(assets, a{name, srv.URL + "/dl/" + name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": r.tag, "assets": assets})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/o/r/releases/latest", serve)
	mux.HandleFunc("/repos/o/r/releases/tags/"+r.tag, serve)
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, req *http.Request) {
		_, _ = w.Write(r.files[strings.TrimPrefix(req.URL.Path, "/dl/")])
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// signedRelease is a release of tag holding this platform's binary, its sha256 and a list signed by priv that names
// version and lists listed as the binary's bytes.
func signedRelease(t *testing.T, tag, version string, pub ed25519.PublicKey, priv ed25519.PrivateKey, body, listed []byte) *ghRelease {
	t.Helper()
	name := assetName(Config{BinaryName: "tool", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, VersionedAssets: true, Tag: tag})
	draft, err := releasesign.PrepareToolsRelease(releasesign.ToolsRelease{
		Version: version, Files: []releasesign.ToolsFile{{Name: name, SHA256: sha(listed)}},
	}, pub)
	if err != nil {
		t.Fatal(err)
	}
	data, sig, err := releasesign.SignToolsRelease(priv, draft)
	if err != nil {
		t.Fatal(err)
	}
	return &ghRelease{tag: tag, files: map[string][]byte{
		name:                                body,
		name + ".sha256":                    []byte(sha(body) + "  " + name + "\n"),
		"tool-" + tag + "-release.json":     data,
		"tool-" + tag + "-release.json.sig": releasesign.EncodeSignature(sig),
	}}
}

func ghConfig(t *testing.T, srv *httptest.Server, key ed25519.PublicKey) (Config, string) {
	t.Helper()
	cfg, exe := cfgFor(t, srv, "v1.0.0")
	cfg.BaseURL, cfg.Token = "", ""
	cfg.GitHub, cfg.APIBase, cfg.VersionedAssets, cfg.ReleaseKey = true, srv.URL, true, key
	return cfg, exe
}

func TestAssetName_Versioned(t *testing.T) {
	got := assetName(Config{BinaryName: "reddington-tools", GOOS: "windows", GOARCH: "amd64", VersionedAssets: true, Tag: "v0.98.0"})
	if got != "reddington-tools-v0.98.0-windows-amd64.exe" {
		t.Errorf("asset = %q", got)
	}
}

func TestGitHub_InstallsTheSignedVersionedAsset(t *testing.T) {
	pub, priv := newKey(t)
	r := signedRelease(t, "v1.1.0", "1.1.0", pub, priv, []byte(newBody), []byte(newBody))
	cfg, exe := ghConfig(t, newGitHub(t, r), pub)
	res, err := Update(context.Background(), cfg)
	if err != nil || !res.Installed {
		t.Fatalf("res %+v err %v", res, err)
	}
	if readFile(t, exe) != newBody || readFile(t, exe+".bak") != oldBody {
		t.Error("the new binary is not in place, or the old one was not kept")
	}
	if len(r.paths) != 1 || r.paths[0] != "/repos/o/r/releases/latest" {
		t.Errorf("API paths = %v", r.paths)
	}
}

func TestGitHub_TagAsksForThatRelease(t *testing.T) {
	pub, priv := newKey(t)
	r := signedRelease(t, "v1.1.0", "1.1.0", pub, priv, []byte(newBody), []byte(newBody))
	cfg, _ := ghConfig(t, newGitHub(t, r), pub)
	cfg.Tag = "v1.1.0"
	if _, err := Check(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(r.paths) != 1 || r.paths[0] != "/repos/o/r/releases/tags/v1.1.0" {
		t.Errorf("API paths = %v", r.paths)
	}
}

func TestGitHub_SignedListRefusals(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, otherPriv := newKey(t)
	good := func() *ghRelease {
		return signedRelease(t, "v1.1.0", "1.1.0", pub, priv, []byte(newBody), []byte(newBody))
	}
	cases := map[string]struct {
		release *ghRelease
		want    error
	}{
		"signed by another key": {
			signedRelease(t, "v1.1.0", "1.1.0", otherPub, otherPriv, []byte(newBody), []byte(newBody)), ErrSignedList},
		"an older version's list under a newer tag": {
			signedRelease(t, "v1.1.0", "1.0.5", pub, priv, []byte(newBody), []byte(newBody)), ErrSignedList},
		"binary swapped with its sha256": {
			signedRelease(t, "v1.1.0", "1.1.0", pub, priv, []byte("evil"), []byte(newBody)), ErrSignedList},
	}
	noList := good()
	delete(noList.files, "tool-v1.1.0-release.json")
	cases["no list"] = struct {
		release *ghRelease
		want    error
	}{noList, ErrSignedListMissing}
	noSig := good()
	delete(noSig.files, "tool-v1.1.0-release.json.sig")
	cases["no signature"] = struct {
		release *ghRelease
		want    error
	}{noSig, ErrSignedListMissing}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, exe := ghConfig(t, newGitHub(t, tc.release), pub)
			if _, err := Update(context.Background(), cfg); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if readFile(t, exe) != oldBody {
				t.Error("the binary changed")
			}
		})
	}
}

func TestParseReleaseURL(t *testing.T) {
	for url, tag := range map[string]string{
		"https://github.com/o/r":                      "",
		"https://github.com/o/r/":                     "",
		"https://github.com/o/r.git":                  "",
		"https://github.com/o/r/releases":             "",
		"https://github.com/o/r/releases/latest":      "",
		"https://github.com/o/r/releases/tag/v0.98.0": "v0.98.0",
	} {
		owner, repo, got, err := ParseReleaseURL(url)
		if err != nil || owner != "o" || repo != "r" || got != tag {
			t.Errorf("%s: %q %q %q %v", url, owner, repo, got, err)
		}
	}
	for _, url := range []string{
		"", "o/r", "http://github.com/o/r", "https://example.com/o/r", "https://github.com.evil.example/o/r",
		"https://user@github.com/o/r", "https://github.com/o", "https://github.com/o/r/issues",
		"https://github.com/o/r/releases/tag", "https://github.com/o/..", "https://github.com/o/r?x=1",
	} {
		if _, _, _, err := ParseReleaseURL(url); !errors.Is(err, ErrReleaseURL) {
			t.Errorf("%q: err = %v, want ErrReleaseURL", url, err)
		}
	}
}

func TestHandle_UpdateFrom(t *testing.T) {
	pub, priv := newKey(t)
	for _, args := range [][]string{
		{"--update-from", "https://github.com/o/r"},
		{"--update-from=https://github.com/o/r/releases/tag/v1.1.0"},
	} {
		r := signedRelease(t, "v1.1.0", "1.1.0", pub, priv, []byte(newBody), []byte(newBody))
		cfg, exe := ghConfig(t, newGitHub(t, r), pub)
		cfg.Owner, cfg.Repo, cfg.GitHub = "someone", "else", false // the URL decides
		var out, errOut strings.Builder
		handled, code := Handle(context.Background(), args, cfg, &out, &errOut)
		if !handled || code != 0 || readFile(t, exe) != newBody {
			t.Errorf("%v: handled %v code %d stderr %q", args, handled, code, errOut.String())
		}
	}
	for _, args := range [][]string{{"--update-from"}, {"--update-from", "https://example.com/o/r"}} {
		var out, errOut strings.Builder
		cfg := Config{BinaryName: "tool", CurrentVersion: "v1.0.0"}
		if handled, code := Handle(context.Background(), args, cfg, &out, &errOut); !handled || code != 1 {
			t.Errorf("%v: handled %v code %d", args, handled, code)
		}
	}
}
