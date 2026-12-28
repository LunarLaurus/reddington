// Copied from bulkhead, selfupdate/selfupdate_test.go at commit 61b9966c7cb2ad91d25843e7202f4caf1b6fa297,
// and adapted for GitHub releases and the signed reddington-tools release.

package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const (
	oldBody = "old binary"
	newBody = "new binary"
	token   = "secret-token"
)

// fakeRelease describes what the fake Gitea serves for one repository.
type fakeRelease struct {
	tag         string
	draft       bool
	prerelease  bool
	none        bool              // /releases/latest answers 404
	files       map[string][]byte // asset name -> content
	sumOverride map[string]string // asset name -> checksum file text
	gotAuth     []string
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// newFake starts a fake Gitea. Every call is recorded with its Authorization header in fr.gotAuth.
func newFake(t *testing.T, fr *fakeRelease) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/api/v1/repos/o/r/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fr.gotAuth = append(fr.gotAuth, r.Header.Get("Authorization"))
		if fr.none {
			http.NotFound(w, r)
			return
		}
		type asset struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		}
		rel := struct {
			TagName    string  `json:"tag_name"`
			Draft      bool    `json:"draft"`
			Prerelease bool    `json:"prerelease"`
			Assets     []asset `json:"assets"`
		}{TagName: fr.tag, Draft: fr.draft, Prerelease: fr.prerelease}
		for name, body := range fr.files {
			rel.Assets = append(rel.Assets, asset{Name: name, URL: srv.URL + "/dl/" + name, Size: int64(len(body))})
		}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		fr.gotAuth = append(fr.gotAuth, r.Header.Get("Authorization"))
		name := strings.TrimPrefix(r.URL.Path, "/dl/")
		if text, ok := fr.sumOverride[name]; ok {
			_, _ = w.Write([]byte(text))
			return
		}
		body, ok := fr.files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// releaseFor builds a release holding the binary and checksum assets for the given platform.
func releaseFor(tag, goos, goarch string, body []byte) *fakeRelease {
	name := fmt.Sprintf("tool-%s-%s", goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	return &fakeRelease{
		tag: tag,
		files: map[string][]byte{
			name:             body,
			name + ".sha256": []byte(sha(body) + "  " + name + "\n"),
		},
	}
}

func cfgFor(t *testing.T, srv *httptest.Server, current string) (Config, string) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "tool")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	// #nosec G306 -- the fixture binary must be executable
	if err := os.WriteFile(exe, []byte(oldBody), 0o755); err != nil {
		t.Fatal(err)
	}
	return Config{
		BaseURL: srv.URL, Owner: "o", Repo: "r", BinaryName: "tool", CurrentVersion: current, Token: token,
		ExePath: exe, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		Smoke: func(context.Context, string) error { return nil },
	}, exe
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	// #nosec G304 -- the test reads a path it created
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseVersion(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		want semver
	}{
		{"v1.2.3", true, semver{1, 2, 3}},
		{"1.2.3", true, semver{1, 2, 3}},
		{"vv3.22.6", true, semver{3, 22, 6}},
		{" v0.15.3 ", true, semver{0, 15, 3}},
		{"dev", false, semver{}},
		{"", false, semver{}},
		{"v1.2", false, semver{}},
		{"v1.2.3-rc1", false, semver{}},
		{"v1.2.3+build", false, semver{}},
		{"v01.2.3", false, semver{}},
		{"v1.-2.3", false, semver{}},
	}
	for _, tc := range cases {
		got, ok := parseVersion(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("parseVersion(%q) = %v, %v; want %v, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNewerThan(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v1.0.1", "v1.0.0", true},
		{"v1.1.0", "v1.0.9", true},
		{"v2.0.0", "v1.9.9", true},
		{"v1.0.0", "v1.0.0", false},
		{"v1.0.0", "v1.0.1", false},
		{"v0.9.0", "v0.15.3", false},
	}
	for _, tc := range cases {
		a, _ := parseVersion(tc.a)
		b, _ := parseVersion(tc.b)
		if got := a.newerThan(b); got != tc.want {
			t.Errorf("%s newerThan %s = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAssetName(t *testing.T) {
	if got := assetName(Config{BinaryName: "tool", GOOS: "windows", GOARCH: "amd64"}); got != "tool-windows-amd64.exe" {
		t.Errorf("windows asset = %q", got)
	}
	if got := assetName(Config{BinaryName: "tool", GOOS: "linux", GOARCH: "arm64"}); got != "tool-linux-arm64" {
		t.Errorf("linux asset = %q", got)
	}
}

func TestCheck_ReportsNewerReleaseWithoutInstalling(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	res, err := Check(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !res.UpdateAvailable || res.Latest != "v1.1.0" || res.Installed {
		t.Errorf("unexpected result %+v", res)
	}
	if got := readFile(t, exe); got != oldBody {
		t.Errorf("Check changed the binary: %q", got)
	}
}

func TestCheck_UpToDateAndNoDowngrade(t *testing.T) {
	for _, current := range []string{"v1.1.0", "v1.2.0"} {
		fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
		cfg, _ := cfgFor(t, newFake(t, fr), current)
		res, err := Check(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.UpdateAvailable {
			t.Errorf("current %s with latest v1.1.0 must not offer an update", current)
		}
	}
}

func TestCheck_IgnoresDraftsAndPrereleases(t *testing.T) {
	for _, mod := range []func(*fakeRelease){
		func(f *fakeRelease) { f.draft = true },
		func(f *fakeRelease) { f.prerelease = true },
		func(f *fakeRelease) { f.none = true },
	} {
		fr := releaseFor("v9.0.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
		mod(fr)
		cfg, _ := cfgFor(t, newFake(t, fr), "v1.0.0")
		if _, err := Check(context.Background(), cfg); !errors.Is(err, ErrNoStableRelease) {
			t.Errorf("want ErrNoStableRelease, got %v", err)
		}
	}
}

func TestCheck_RejectsUnknownCurrentVersion(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, _ := cfgFor(t, newFake(t, fr), "dev")
	if _, err := Check(context.Background(), cfg); !errors.Is(err, ErrVersionUnknown) {
		t.Errorf("want ErrVersionUnknown, got %v", err)
	}
}

func TestCheck_NoAssetForPlatform(t *testing.T) {
	fr := releaseFor("v1.1.0", "plan9", "mips", []byte(newBody))
	cfg, _ := cfgFor(t, newFake(t, fr), "v1.0.0")
	_, err := Check(context.Background(), cfg)
	if !errors.Is(err, ErrNoPlatformAsset) {
		t.Fatalf("want ErrNoPlatformAsset, got %v", err)
	}
	if !strings.Contains(err.Error(), assetName(cfg)) {
		t.Errorf("error should name the wanted asset %q: %v", assetName(cfg), err)
	}
}

func TestCheck_MissingChecksumRefused(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	delete(fr.files, assetName(Config{BinaryName: "tool", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH})+".sha256")
	cfg, _ := cfgFor(t, newFake(t, fr), "v1.0.0")
	if _, err := Check(context.Background(), cfg); !errors.Is(err, ErrChecksumMissing) {
		t.Errorf("want ErrChecksumMissing, got %v", err)
	}
}

func TestUpdate_InstallsAndKeepsBackup(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	res, err := Update(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Installed || res.BackupPath != exe+".bak" {
		t.Fatalf("unexpected result %+v", res)
	}
	if got := readFile(t, exe); got != newBody {
		t.Errorf("binary = %q, want the new one", got)
	}
	if got := readFile(t, res.BackupPath); got != oldBody {
		t.Errorf("backup = %q, want the old binary", got)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".*-update-*"))
	if len(left) != 0 {
		t.Errorf("staging files left behind: %v", left)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(exe)
		if err != nil || info.Mode().Perm()&0o111 == 0 {
			t.Errorf("installed binary is not executable: %v %v", info, err)
		}
	}
}

func TestUpdate_ReplacesAnOlderBackup(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	// #nosec G306 -- the fixture binary must be executable
	if err := os.WriteFile(exe+".bak", []byte("ancient"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, exe+".bak"); got != oldBody {
		t.Errorf("backup = %q, want the binary that was running", got)
	}
}

func TestUpdate_AlreadyCurrentChangesNothing(t *testing.T) {
	fr := releaseFor("v1.0.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	res, err := Update(context.Background(), cfg)
	if err != nil || res.Installed {
		t.Fatalf("res %+v err %v", res, err)
	}
	if got := readFile(t, exe); got != oldBody {
		t.Errorf("binary changed to %q", got)
	}
	if _, err := os.Stat(exe + ".bak"); err == nil {
		t.Error("a backup was made although nothing was installed")
	}
}

func TestUpdate_ChecksumMismatchLeavesBinaryAlone(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	name := assetName(Config{BinaryName: "tool", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH})
	fr.sumOverride = map[string]string{name + ".sha256": sha([]byte("something else")) + "\n"}
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	_, err := Update(context.Background(), cfg)
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("want ErrChecksumMismatch, got %v", err)
	}
	if got := readFile(t, exe); got != oldBody {
		t.Errorf("binary changed to %q", got)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".*-update-*"))
	if len(left) != 0 {
		t.Errorf("staging files left behind: %v", left)
	}
}

func TestUpdate_GarbageChecksumFileRefused(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	name := assetName(Config{BinaryName: "tool", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH})
	fr.sumOverride = map[string]string{name + ".sha256": "<html>not a digest</html>"}
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	if _, err := Update(context.Background(), cfg); err == nil {
		t.Fatal("a checksum file that is not a digest must be refused")
	}
	if got := readFile(t, exe); got != oldBody {
		t.Errorf("binary changed to %q", got)
	}
}

func TestUpdate_SmokeFailureLeavesBinaryAlone(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	cfg.Smoke = func(context.Context, string) error { return errors.New("exit status 1") }
	_, err := Update(context.Background(), cfg)
	if !errors.Is(err, ErrSmokeTest) {
		t.Fatalf("want ErrSmokeTest, got %v", err)
	}
	if got := readFile(t, exe); got != oldBody {
		t.Errorf("binary changed to %q", got)
	}
	if _, err := os.Stat(exe + ".bak"); err == nil {
		t.Error("a backup was made although nothing was installed")
	}
}

func TestUpdate_SmokeRunsOnTheStagedFileNotTheLiveOne(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	var smoked string
	cfg.Smoke = func(_ context.Context, p string) error {
		smoked = p
		if readFile(t, exe) != oldBody {
			t.Error("the live binary was already replaced before the smoke test")
		}
		return nil
	}
	if _, err := Update(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if smoked == "" || smoked == exe {
		t.Errorf("smoke ran on %q, want a staged file", smoked)
	}
}

func TestToken_SentToTheGiteaHostOnly(t *testing.T) {
	var foreign string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreign = r.Header.Get("Authorization")
	}))
	t.Cleanup(other.Close)

	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	srv := newFake(t, fr)
	cfg, _ := cfgFor(t, srv, "v1.0.0")
	if _, err := Update(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(fr.gotAuth) == 0 {
		t.Fatal("no requests recorded")
	}
	for _, h := range fr.gotAuth {
		if h != "token "+token {
			t.Errorf("request to the Gitea host carried %q", h)
		}
	}

	resp, err := get(context.Background(), withDefaults(cfg), other.URL+"/asset")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if foreign != "" {
		t.Errorf("token leaked to a foreign host: %q", foreign)
	}
}

func TestHandle(t *testing.T) {
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, []byte(newBody))
	srv := newFake(t, fr)

	t.Run("no flag is not handled", func(t *testing.T) {
		cfg, _ := cfgFor(t, srv, "v1.0.0")
		var out, errOut strings.Builder
		if handled, _ := Handle(context.Background(), []string{"list", "--json"}, cfg, &out, &errOut); handled {
			t.Error("a command line without --update must not be handled")
		}
	})
	t.Run("check reports and does not install", func(t *testing.T) {
		cfg, exe := cfgFor(t, srv, "v1.0.0")
		var out, errOut strings.Builder
		handled, code := Handle(context.Background(), []string{"--update", "--check"}, cfg, &out, &errOut)
		if !handled || code != 0 {
			t.Fatalf("handled %v code %d stderr %q", handled, code, errOut.String())
		}
		if !strings.Contains(out.String(), "v1.0.0 -> v1.1.0 available") {
			t.Errorf("output = %q", out.String())
		}
		if got := readFile(t, exe); got != oldBody {
			t.Errorf("--check changed the binary: %q", got)
		}
	})
	t.Run("update installs", func(t *testing.T) {
		cfg, exe := cfgFor(t, srv, "v1.0.0")
		var out, errOut strings.Builder
		handled, code := Handle(context.Background(), []string{"--update"}, cfg, &out, &errOut)
		if !handled || code != 0 {
			t.Fatalf("handled %v code %d stderr %q", handled, code, errOut.String())
		}
		if got := readFile(t, exe); got != newBody {
			t.Errorf("binary = %q", got)
		}
		if !strings.Contains(out.String(), "updated v1.0.0 -> v1.1.0") {
			t.Errorf("output = %q", out.String())
		}
	})
	t.Run("up to date", func(t *testing.T) {
		cfg, _ := cfgFor(t, srv, "v1.1.0")
		var out, errOut strings.Builder
		if handled, code := Handle(context.Background(), []string{"--update"}, cfg, &out, &errOut); !handled || code != 0 {
			t.Fatalf("handled %v code %d", handled, code)
		}
		if !strings.Contains(out.String(), "is up to date") {
			t.Errorf("output = %q", out.String())
		}
	})
	t.Run("errors exit 1 and never print the token", func(t *testing.T) {
		cfg, _ := cfgFor(t, srv, "dev")
		var out, errOut strings.Builder
		handled, code := Handle(context.Background(), []string{"--update"}, cfg, &out, &errOut)
		if !handled || code != 1 {
			t.Fatalf("handled %v code %d", handled, code)
		}
		if strings.Contains(errOut.String(), token) || strings.Contains(out.String(), token) {
			t.Error("the token appeared in output")
		}
	})
}

// TestMain turns the test binary into a stand-in tool: with SELFUPDATE_HELPER set it ignores the test flags and exits
// with the code in the variable, which lets the default smoke test run a real process.
func TestMain(m *testing.M) {
	if code := os.Getenv("SELFUPDATE_HELPER"); code != "" {
		n, _ := strconv.Atoi(code)
		os.Exit(n)
	}
	os.Exit(m.Run())
}

func TestDefaultSmoke_RunsTheBinaryWithVersion(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SELFUPDATE_HELPER", "0")
	if err := runSmoke(context.Background(), self, []string{"--version"}); err != nil {
		t.Errorf("a binary that exits 0 must pass: %v", err)
	}
	t.Setenv("SELFUPDATE_HELPER", "3")
	if err := runSmoke(context.Background(), self, []string{"--version"}); err == nil {
		t.Error("a binary that exits non-zero must fail the smoke test")
	}
	if err := runSmoke(context.Background(), filepath.Join(t.TempDir(), "missing"), []string{"--version"}); err == nil {
		t.Error("a missing binary must fail the smoke test")
	}
}

func TestUpdate_RefusesAForeignPlatform(t *testing.T) {
	fr := releaseFor("v1.1.0", "plan9", "mips", []byte(newBody))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	cfg.GOOS, cfg.GOARCH = "plan9", "mips"
	if _, err := Update(context.Background(), cfg); !errors.Is(err, ErrForeignPlatform) {
		t.Fatalf("want ErrForeignPlatform, got %v", err)
	}
	if got := readFile(t, exe); got != oldBody {
		t.Errorf("binary changed to %q", got)
	}
	// Check only reports, so it may look at any platform's asset.
	if res, err := Check(context.Background(), cfg); err != nil || !res.UpdateAvailable {
		t.Errorf("Check should still report for a foreign platform: %+v %v", res, err)
	}
}

func TestUpdate_SmokeArgsAreConfigurable(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SELFUPDATE_HELPER", "0")
	fr := releaseFor("v1.1.0", runtime.GOOS, runtime.GOARCH, mustRead(t, self))
	cfg, exe := cfgFor(t, newFake(t, fr), "v1.0.0")
	cfg.Smoke = nil
	cfg.SmokeArgs = []string{"selfcheck", "--strict"}
	res, err := Update(context.Background(), cfg)
	if err != nil || !res.Installed {
		t.Fatalf("res %+v err %v", res, err)
	}
	if readFile(t, exe) != string(mustRead(t, self)) {
		t.Error("the new binary was not installed")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	// #nosec G304 -- the test reads its own executable
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
