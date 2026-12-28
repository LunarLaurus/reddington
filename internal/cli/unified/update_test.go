package unified

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/releasesign"
	"reddington/internal/scaffold"
	"reddington/internal/selfupdate"
)

func TestTheBuiltInReleaseKeyIsTheCommittedOne(t *testing.T) {
	raw, err := os.ReadFile("../../../release/release-key.pub")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != releaseKeyText {
		t.Error("releaseKeyText differs from release/release-key.pub")
	}
	if _, err := releasesign.ParsePublicKey(releaseKeyText); err != nil {
		t.Error(err)
	}
}

func TestVersionPrintsAndExitsZero(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := testApp().Run("reddington", []string{"--version"}, nil, &out, &errOut); code != 0 || out.String() != "reddington dev\n" {
		t.Errorf("code %d, out %q", code, out.String())
	}
}

func TestUpdateRefusesOtherArguments(t *testing.T) {
	for _, args := range [][]string{{"--update", "--chekc"}, {"--update", "now"}, {"--update-from"}} {
		var out, errOut bytes.Buffer
		if code := runUpdate(context.Background(), args, updateConfig(), &out, &errOut); code != 2 {
			t.Errorf("%v: code %d, stderr %q", args, code, errOut.String())
		}
	}
}

// fakeRelease serves release v9.0.0 with "new" as the binary of this platform. With a key it is signed by that key,
// and without one it has a .sha256 and no signed file.
func fakeRelease(t *testing.T, key ed25519.PrivateKey) *httptest.Server {
	t.Helper()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	asset := "reddington-v9.0.0-" + runtime.GOOS + "-" + runtime.GOARCH + suffix
	sum := sha256.Sum256([]byte("new"))
	files := map[string][]byte{asset: []byte("new"), asset + ".sha256": []byte(hex.EncodeToString(sum[:]))}
	if key != nil {
		pub, _ := key.Public().(ed25519.PublicKey)
		list, err := releasesign.PrepareToolsRelease(releasesign.ToolsRelease{Version: "9.0.0",
			Files: []releasesign.ToolsFile{{Name: asset, SHA256: hex.EncodeToString(sum[:])}}}, pub)
		if err != nil {
			t.Fatal(err)
		}
		data, sig, err := releasesign.SignToolsRelease(key, list)
		if err != nil {
			t.Fatal(err)
		}
		files["reddington-v9.0.0-release.json"] = data
		files["reddington-v9.0.0-release.json.sig"] = releasesign.EncodeSignature(sig)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/dl/"); ok {
			_, _ = w.Write(files[name])
			return
		}
		var assets []map[string]string
		for name := range files {
			assets = append(assets, map[string]string{"name": name, "browser_download_url": srv.URL + "/dl/" + name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v9.0.0", "assets": assets})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// served points the commands at a release and at a file to update, leaving the release key to the command.
func served(t *testing.T, srv *httptest.Server, exe string) {
	t.Helper()
	real := updateConfig
	t.Cleanup(func() { updateConfig = real })
	updateConfig = func() selfupdate.Config {
		cfg := real()
		cfg.APIBase, cfg.ExePath = srv.URL, exe
		cfg.Smoke = func(context.Context, string) error { return nil }
		return cfg
	}
}

// TestTheCommandsRefuseAReleaseTheReleaseKeyDidNotSign goes through the front and through the standalone build, with
// nothing setting a key: a release without a signed file, and one signed by another key, install nothing.
func TestTheCommandsRefuseAReleaseTheReleaseKeyDidNotSign(t *testing.T) {
	oldVersion := version
	defer func() { version = oldVersion }()
	_, wrong, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		key  ed25519.PrivateKey
		want string
	}{
		"unsigned":  {nil, "no signed release file"},
		"wrong key": {wrong, "signed release file refuses"},
	} {
		exe := filepath.Join(t.TempDir(), "reddington")
		writeFile(t, exe, "old")
		served(t, fakeRelease(t, tc.key), exe)
		for how, run := range map[string]func(out, errOut io.Writer) int{
			"front": func(out, errOut io.Writer) int {
				app := testApp()
				app.Version = "1.0.0"
				return app.Run("reddington", []string{"--update"}, nil, out, errOut)
			},
			"standalone": func(out, errOut io.Writer) int {
				return Standalone("1.0.0", Tool{Name: "tools", Refreshes: true}, []string{"--update"}, nil, out, errOut)
			},
		} {
			var out, errOut bytes.Buffer
			code := run(&out, &errOut)
			body, err := os.ReadFile(exe)
			if code != 1 || !strings.Contains(errOut.String(), tc.want) || err != nil || string(body) != "old" {
				t.Errorf("%s, %s: code %d, file %q, stderr %q", name, how, code, body, errOut.String())
			}
		}
	}
}

// TestAnUpdateLeavesNoOldGateBeside: a copy and a hard link under the gate's name are replaced by the new binary, a
// check changes nothing, and a gate elsewhere on PATH is named.
func TestAnUpdateLeavesNoOldGateBeside(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	dir, elsewhere := t.TempDir(), t.TempDir()
	exe := filepath.Join(dir, "reddington"+suffix)
	gate := filepath.Join(dir, "reddington-x86gate"+suffix)
	linked := filepath.Join(dir, "reddington-mcp"+suffix)
	writeFile(t, exe, "old")
	writeFile(t, gate, "an older gate")
	if err := os.Link(exe, linked); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(elsewhere, "reddington-x86gate"+suffix)
	if err := os.WriteFile(other, []byte("another gate"), 0o755); err != nil { //nolint:gosec // G306: found on PATH
		t.Fatal(err)
	}
	t.Setenv("PATH", elsewhere)
	cfg := updateConfig()
	cfg.APIBase, cfg.CurrentVersion, cfg.ExePath, cfg.ReleaseKey = fakeRelease(t, priv).URL, "v1.0.0", exe, pub
	cfg.Smoke = func(context.Context, string) error { return nil }
	update := func(args ...string) (string, string) {
		var out, errOut bytes.Buffer
		if code := runUpdate(context.Background(), args, cfg, &out, &errOut); code != 0 {
			t.Fatalf("%v: code %d, stderr %q", args, code, errOut.String())
		}
		return out.String(), errOut.String()
	}
	content := func(path string) string {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	update("--update", "--check")
	if content(gate) != "an older gate" || content(exe) != "old" {
		t.Errorf("a check changed files: %q %q", content(gate), content(exe))
	}
	out, errOut := update("--update")
	for _, p := range []string{exe, gate, linked} {
		if content(p) != "new" {
			t.Errorf("%s is %q after the update", p, content(p))
		}
	}
	if content(gate+".bak") != "an older gate" || !strings.Contains(out, "updated "+gate) {
		t.Errorf("out %q", out)
	}
	if !strings.Contains(errOut, other) || content(other) != "another gate" {
		t.Errorf("the gate on PATH: stderr %q, content %q", errOut, content(other))
	}
	// A copy that is still old when the binary is already current is replaced too.
	writeFile(t, gate+".stale", "stale")
	if err := os.Rename(gate+".stale", gate); err != nil {
		t.Fatal(err)
	}
	cfg.CurrentVersion = "v9.0.0"
	update("--update")
	if content(gate) != "new" {
		t.Errorf("an update with nothing to install left %q", content(gate))
	}
}

func TestAProjectWithoutARecordIsToldEachKeptFile(t *testing.T) {
	var out bytes.Buffer
	report(&out, scaffold.Untouched{Kept: []string{"a", "b"}, NoRecord: true}, false)
	if strings.Count(out.String(), "\n") != 3 || !strings.Contains(out.String(), "kept a ") ||
		!strings.Contains(out.String(), "kept b ") || !strings.Contains(out.String(), "scaffold --refresh") {
		t.Errorf("out %q", out.String())
	}
}

const skillFile = ".claude/skills/reddington/SKILL.md"

// scaffolded writes a project the refresh can work on: the record and one skill file as an older version wrote it.
func scaffolded(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	record := "id = \"x\"\ntitle = \"X\"\npublisher = \"P\"\nbuild = \"1\"\nrights = \"P\"\nowner = \"o\"\nprefix = \"x\"\n" +
		"flags = \"-O2\"\ncompiler = \"msvc-7.1\"\nexe = \"X.EXE\"\ncode_end = \"0x401000\"\nsha256 = [\"00\"]\n"
	sum := sha256.Sum256([]byte("old\n"))
	for name, body := range map[string]string{
		scaffold.RecordFile:  record,
		skillFile:            "old\n",
		scaffold.WrittenFile: hex.EncodeToString(sum[:]) + "  " + skillFile + "\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRefreshAfterUpdateRunsOncePerVersionAndCanBeSkipped(t *testing.T) {
	oldVersion, oldStamp, oldEnv := version, stampPath, lookupEnv
	defer func() { version, stampPath, lookupEnv = oldVersion, oldStamp, oldEnv }()
	stamp := filepath.Join(t.TempDir(), "state", "refreshed.json")
	stampPath = func() (string, error) { return stamp, nil }
	env := map[string]string{}
	lookupEnv = func(name string) string { return env[name] }
	dir := scaffolded(t)
	t.Chdir(dir)
	skill := filepath.Join(dir, filepath.FromSlash(skillFile))
	runIt := func() string {
		var errOut bytes.Buffer
		refreshAfterUpdate(&errOut)
		return errOut.String()
	}

	version = "dev"
	if out := runIt(); out != "" {
		t.Errorf("a source build refreshed: %q", out)
	}
	version = "1.2.0"
	for _, name := range []string{"REDDINGTON_SKIP_REFRESH", "CI", "GIT_DIR", "GIT_INDEX_FILE"} {
		env[name] = "1"
		if out := runIt(); out != "" {
			t.Errorf("%s did not skip the refresh: %q", name, out)
		}
		delete(env, name)
	}
	if out := runIt(); !strings.Contains(out, "refreshed .claude/skills/reddington/SKILL.md") {
		t.Fatalf("first run of the version: %q", out)
	}
	if err := os.WriteFile(skill, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := runIt(); out != "" {
		t.Errorf("the same version refreshed twice: %q", out)
	}
	version = "1.10.0"
	if out := runIt(); !strings.Contains(out, "kept .claude/skills/reddington/SKILL.md") {
		t.Errorf("a newer version did not report the edited file: %q", out)
	}
	if body, _ := os.ReadFile(skill); string(body) != "mine\n" {
		t.Errorf("the edited file was overwritten: %q", body)
	}
}
