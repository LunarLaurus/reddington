// Copied from bulkhead, selfupdate/selfupdate.go at commit 61b9966c7cb2ad91d25843e7202f4caf1b6fa297,
// and adapted for GitHub releases and the signed reddington-tools release.

// Package selfupdate lets a CLI replace its own binary with the newest stable release published on a Gitea or on
// GitHub. It reads the release page, picks the asset built for the running platform, checks its SHA-256 against the
// checksum published beside it, runs the new binary once as a smoke test, and then swaps it in. The old binary is kept
// as "<exe>.bak". Nothing is installed unless every step succeeds, so a failed update leaves the running binary alone.
//
// Release assets follow the fleet naming rule: "<binary>-<goos>-<goarch>" (with ".exe" on Windows) plus a sibling
// "<asset>.sha256" holding the hex digest. With Config.VersionedAssets the release tag follows the binary name, as
// Reddington's GitHub releases name them: "reddington-v1.2.3-linux-amd64". With Config.ReleaseKey the release
// must also carry "<binary>-<tag>-release.json" and its ".sig", signed by that key, naming the tag's version and
// listing the asset with its SHA-256.
//
// What the gating guarantees, and what it does not: the checksum comes from the same release as the binary, so it
// catches a corrupt or truncated download and a binary uploaded without its matching checksum. It does not defend
// against someone who can publish a release, because they can publish both files; Config.ReleaseKey does, because the
// private key is not on the release page. The default smoke test only proves
// the file starts and answers "--version"; set Config.SmokeArgs to run a stronger self-check.
//
// Wire it in beside cliargs.HandleHelp, after help has been handled and before any client or credential is built:
//
//	cfg := selfupdate.Config{
//	    GitHub: true, Owner: "LunarLaurus", Repo: "reddington", VersionedAssets: true,
//	    BinaryName: "reddington", CurrentVersion: version, ReleaseKey: key,
//	}
//	if handled, code := selfupdate.Handle(ctx, os.Args[1:], cfg, os.Stdout, os.Stderr); handled {
//	    os.Exit(code)
//	}
//
// "--update" installs the latest stable release. "--update --check" only reports what would happen.
// "--update-from <url>" takes the release from a GitHub repository or release URL instead (see ParseReleaseURL).
package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"reddington/internal/releasesign"
)

// Sentinel errors. Callers can match them with errors.Is.
var (
	// ErrNoStableRelease means the repository has no published release that is neither a draft nor a prerelease.
	ErrNoStableRelease = errors.New("selfupdate: no stable release published")
	// ErrNoPlatformAsset means the latest release has no binary for the running platform.
	ErrNoPlatformAsset = errors.New("selfupdate: release has no asset for this platform")
	// ErrChecksumMissing means the release publishes no SHA-256 file beside the binary. The update is refused.
	ErrChecksumMissing = errors.New("selfupdate: release has no sha256 for the asset")
	// ErrChecksumMismatch means the downloaded binary does not match its published SHA-256. The update is refused.
	ErrChecksumMismatch = errors.New("selfupdate: sha256 of the download does not match the release")
	// ErrVersionUnknown means the running version is not a plain semantic version such as v1.2.3.
	ErrVersionUnknown = errors.New("selfupdate: current version is not a semantic version")
	// ErrForeignPlatform means Update was asked to install a binary built for a platform other than the running one.
	ErrForeignPlatform = errors.New("selfupdate: refusing to install a binary for another platform")
	// ErrSmokeTest means the downloaded binary failed to run. The running binary is left untouched.
	ErrSmokeTest = errors.New("selfupdate: downloaded binary failed its smoke test")
	// ErrSignedListMissing means Config.ReleaseKey is set and the release publishes no signed list of its files.
	ErrSignedListMissing = errors.New("selfupdate: release has no signed release file")
	// ErrSignedList means the signed release file does not verify, names another version or does not list the asset.
	ErrSignedList = errors.New("selfupdate: the signed release file refuses this download")
	// ErrReleaseURL means a URL does not name a GitHub repository or release.
	ErrReleaseURL = errors.New("selfupdate: not a GitHub repository or release URL")
)

const (
	maxBinaryBytes   = 512 << 20
	maxChecksumBytes = 4 << 10
	maxReleaseBytes  = 4 << 20
	smokeTimeout     = 10 * time.Second
	maxListBytes     = 64 << 10

	// GitHubAPI is the API root Config.GitHub reads when Config.APIBase is empty.
	GitHubAPI = "https://api.github.com"
)

// Config describes the binary being updated and where its releases live.
type Config struct {
	// BaseURL is the Gitea root, for example "https://gitea.example.com".
	BaseURL string
	// Owner and Repo name the repository whose releases carry the binary.
	Owner, Repo string
	// BinaryName is the asset prefix, for example "reddington".
	BinaryName string
	// CurrentVersion is the running version, for example "v0.15.3". It must be a plain semantic version.
	CurrentVersion string
	// Token is an optional Gitea token. It is sent only to BaseURL's host, and never logged.
	Token string
	// HTTPClient is optional. The default has a 5 minute timeout.
	HTTPClient *http.Client
	// ExePath is the binary to replace. It defaults to the running executable with symlinks resolved.
	ExePath string
	// GOOS and GOARCH choose the asset. They default to the running platform. Check accepts any value; Update only the
	// running platform.
	GOOS, GOARCH string
	// SmokeArgs are the arguments the default smoke test runs the downloaded binary with. The default is "--version".
	// A tool with a stronger self-check, such as one that loads its config, can name it here.
	SmokeArgs []string
	// Smoke replaces the default smoke test entirely. The default runs the binary with SmokeArgs and requires a zero
	// exit. Update refuses a GOOS or GOARCH other than the running platform, so the binary can always be run.
	Smoke func(ctx context.Context, path string) error
	// GitHub reads releases from the GitHub API (APIBase) instead of a Gitea at BaseURL.
	GitHub bool
	// APIBase is the GitHub API root. It defaults to GitHubAPI; tests point it at a local server.
	APIBase string
	// Tag asks for one release by its tag instead of the latest. An older release is still never installed.
	Tag string
	// VersionedAssets names assets "<binary>-<tag>-<goos>-<goarch>".
	VersionedAssets bool
	// ReleaseKey, when set, requires the release's signed file and checks the download against it.
	ReleaseKey ed25519.PublicKey
}

// Result reports what Check or Update found and did.
type Result struct {
	// Current is the running version and Latest the newest stable release tag.
	Current, Latest string
	// UpdateAvailable is true when Latest is newer than Current.
	UpdateAvailable bool
	// Asset is the release asset chosen for this platform.
	Asset string
	// Installed is true when Update replaced the binary.
	Installed bool
	// BackupPath is where the previous binary was kept. It is empty unless Installed.
	BackupPath string
}

type release struct {
	TagName    string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []asset `json:"assets"`
}

type asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// Check reports whether a newer stable release exists. It downloads nothing and changes nothing.
func Check(ctx context.Context, cfg Config) (Result, error) {
	cfg = withDefaults(cfg)
	res, _, err := inspect(ctx, cfg)
	return res, err
}

// Update installs the latest stable release when it is newer than the running version. It returns early, with
// Installed false, when the binary is already current.
func Update(ctx context.Context, cfg Config) (Result, error) {
	cfg = withDefaults(cfg)
	if cfg.GOOS != runtime.GOOS || cfg.GOARCH != runtime.GOARCH {
		return Result{Current: cfg.CurrentVersion}, fmt.Errorf("%w: %s/%s asked for, running %s/%s", ErrForeignPlatform,
			cfg.GOOS, cfg.GOARCH, runtime.GOOS, runtime.GOARCH)
	}
	res, files, err := inspect(ctx, cfg)
	if err != nil || !res.UpdateAvailable {
		return res, err
	}
	exe, err := resolveExe(cfg)
	if err != nil {
		return res, err
	}
	var signed *releasesign.ToolsRelease
	if cfg.ReleaseKey != nil {
		if signed, err = fetchSigned(ctx, cfg, files); err != nil {
			return res, err
		}
	}
	staged, err := stage(ctx, cfg, exe, files.bin, files.sum, signed)
	if err != nil {
		return res, err
	}
	defer func() { _ = os.Remove(staged) }() // gone already after a successful rename
	smoke := cfg.Smoke
	if smoke == nil {
		args := cfg.SmokeArgs
		if len(args) == 0 {
			args = []string{"--version"}
		}
		smoke = func(ctx context.Context, path string) error { return runSmoke(ctx, path, args) }
	}
	if err := smoke(ctx, staged); err != nil {
		return res, fmt.Errorf("%w: %v", ErrSmokeTest, err)
	}
	backup, err := swapIn(exe, staged)
	if err != nil {
		return res, err
	}
	res.Installed, res.BackupPath = true, backup
	return res, nil
}

// Handle runs the "--update" and "--update-from <url>" flags for a CLI. It returns handled false when args holds
// neither, so the CLI carries on. Otherwise it prints the outcome and returns the exit code the CLI should use: 0 when the binary was
// updated, was already current, or "--check" ran; 1 on any error.
func Handle(ctx context.Context, args []string, cfg Config, stdout, stderr io.Writer) (handled bool, code int) {
	update, check := false, false
	from, fromGiven := "", false
	for i, a := range args {
		switch {
		case a == "--update":
			update = true
		case a == "--check":
			check = true
		case a == "--update-from":
			update, fromGiven = true, true
			if i+1 < len(args) {
				from = args[i+1]
			}
		case strings.HasPrefix(a, "--update-from="):
			update, fromGiven = true, true
			from = strings.TrimPrefix(a, "--update-from=")
		}
	}
	if !update {
		return false, 0
	}
	if fromGiven {
		owner, repo, tag, err := ParseReleaseURL(from)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: update failed: %v\n", cfg.BinaryName, err)
			return true, 1
		}
		cfg.GitHub, cfg.Owner, cfg.Repo, cfg.Tag = true, owner, repo, tag
	}
	run := Update
	if check {
		run = Check
	}
	res, err := run(ctx, cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: update failed: %v\n", cfg.BinaryName, err)
		return true, 1
	}
	switch {
	case !res.UpdateAvailable:
		_, _ = fmt.Fprintf(stdout, "%s %s is up to date (latest stable %s)\n", cfg.BinaryName, res.Current, res.Latest)
	case res.Installed:
		_, _ = fmt.Fprintf(stdout, "%s updated %s -> %s; previous binary kept at %s\n",
			cfg.BinaryName, res.Current, res.Latest, res.BackupPath)
	default:
		_, _ = fmt.Fprintf(stdout, "%s %s -> %s available (%s); run with --update to install\n",
			cfg.BinaryName, res.Current, res.Latest, res.Asset)
	}
	return true, 0
}

func withDefaults(cfg Config) Config {
	if cfg.GOOS == "" {
		cfg.GOOS = runtime.GOOS
	}
	if cfg.GOARCH == "" {
		cfg.GOARCH = runtime.GOARCH
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	}
	if cfg.APIBase == "" {
		cfg.APIBase = GitHubAPI
	}
	cfg.APIBase = strings.TrimRight(cfg.APIBase, "/")
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return cfg
}

// assetName builds the release asset name for the target platform. With VersionedAssets cfg.Tag is the release's tag.
func assetName(cfg Config) string {
	prefix := cfg.BinaryName
	if cfg.VersionedAssets {
		prefix += "-" + cfg.Tag
	}
	name := fmt.Sprintf("%s-%s-%s", prefix, cfg.GOOS, cfg.GOARCH)
	if cfg.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// picked holds the assets of a release that an update reads.
type picked struct {
	bin, sum, list, sig asset
	tag                 string
}

// inspect finds the latest stable release and the platform asset, and decides whether an update is available. It
// returns the assets only when an update is available.
func inspect(ctx context.Context, cfg Config) (res Result, files picked, err error) {
	res.Current = cfg.CurrentVersion
	cur, ok := parseVersion(cfg.CurrentVersion)
	if !ok {
		return res, files, fmt.Errorf("%w: %q", ErrVersionUnknown, cfg.CurrentVersion)
	}
	rel, err := latestStable(ctx, cfg)
	if err != nil {
		return res, files, err
	}
	res.Latest = rel.TagName
	latest, ok := parseVersion(rel.TagName)
	if !ok {
		return res, files, fmt.Errorf("selfupdate: latest release tag %q is not a semantic version", rel.TagName)
	}
	if !latest.newerThan(cur) {
		return res, files, nil
	}
	files.tag = rel.TagName
	cfg.Tag = rel.TagName
	want := assetName(cfg)
	list := fmt.Sprintf("%s-%s-release.json", cfg.BinaryName, rel.TagName)
	res.Asset = want
	for _, a := range rel.Assets {
		switch a.Name {
		case want:
			files.bin = a
		case want + ".sha256":
			files.sum = a
		case list:
			files.list = a
		case list + ".sig":
			files.sig = a
		}
	}
	if files.bin.Name == "" {
		return res, files, fmt.Errorf("%w: %s %s/%s needs %q", ErrNoPlatformAsset, rel.TagName, cfg.GOOS,
			cfg.GOARCH, want)
	}
	if files.sum.Name == "" {
		return res, files, fmt.Errorf("%w: %s", ErrChecksumMissing, want)
	}
	if cfg.ReleaseKey != nil && (files.list.Name == "" || files.sig.Name == "") {
		return res, files, fmt.Errorf("%w: %s needs %q and its .sig", ErrSignedListMissing, rel.TagName, list)
	}
	res.UpdateAvailable = true
	return res, files, nil
}

// fetchSigned reads the release's signed file and its signature, verifies them with cfg.ReleaseKey and requires the
// signed version to be the tag's, so an old signed list cannot be passed off under a newer tag.
func fetchSigned(ctx context.Context, cfg Config, files picked) (*releasesign.ToolsRelease, error) {
	data, err := fetchSmall(ctx, cfg, files.list)
	if err != nil {
		return nil, err
	}
	text, err := fetchSmall(ctx, cfg, files.sig)
	if err != nil {
		return nil, err
	}
	sig, err := releasesign.ParseSignature(text)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignedList, err)
	}
	signed, err := releasesign.VerifyTools(releasesign.State{ReleaseKey: cfg.ReleaseKey}, data, sig)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignedList, err)
	}
	if signed.Version != strings.TrimPrefix(files.tag, "v") {
		return nil, fmt.Errorf("%w: it names version %s under tag %s", ErrSignedList, signed.Version, files.tag)
	}
	return &signed, nil
}

// fetchSmall downloads a release file of at most maxListBytes.
func fetchSmall(ctx context.Context, cfg Config, a asset) ([]byte, error) {
	resp, err := get(ctx, cfg, a.URL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("selfupdate: downloading %s: HTTP %d", a.Name, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("selfupdate: reading %s: %w", a.Name, err)
	}
	if len(raw) > maxListBytes {
		return nil, fmt.Errorf("selfupdate: %s exceeds %d bytes", a.Name, maxListBytes)
	}
	return raw, nil
}

// ParseReleaseURL reads a GitHub repository URL (https://github.com/<owner>/<repo>, with or without "/releases" or
// "/releases/latest") or one release's URL (".../releases/tag/<tag>"). tag is empty for the latest release.
func ParseReleaseURL(raw string) (owner, repo, tag string, err error) {
	bad := fmt.Errorf("%w: %q", ErrReleaseURL, raw)
	u, perr := url.Parse(raw)
	if perr != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", bad
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", "", "", bad
		}
	}
	switch {
	case len(parts) == 2, len(parts) == 3 && parts[2] == "releases",
		len(parts) == 4 && parts[2] == "releases" && parts[3] == "latest":
	case len(parts) == 5 && parts[2] == "releases" && parts[3] == "tag":
		tag = parts[4]
	default:
		return "", "", "", bad
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), tag, nil
}

// latestStable reads the newest release that is neither a draft nor a prerelease.
func latestStable(ctx context.Context, cfg Config) (release, error) {
	root := cfg.BaseURL + "/api/v1"
	if cfg.GitHub {
		root = cfg.APIBase
	}
	which := "latest"
	if cfg.Tag != "" {
		which = "tags/" + url.PathEscape(cfg.Tag)
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/%s", root, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), which)
	resp, err := get(ctx, cfg, endpoint)
	if err != nil {
		return release{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return release{}, ErrNoStableRelease
	}
	if resp.StatusCode != http.StatusOK {
		return release{}, fmt.Errorf("selfupdate: reading latest release: HTTP %d", resp.StatusCode)
	}
	var rel release
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseBytes)).Decode(&rel); err != nil {
		return release{}, fmt.Errorf("selfupdate: decoding latest release: %w", err)
	}
	if rel.Draft || rel.Prerelease || rel.TagName == "" {
		return release{}, ErrNoStableRelease
	}
	return rel, nil
}

// get issues a GET. The token is attached only when the target host is the configured Gitea host.
func get(ctx context.Context, cfg Config, target string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("selfupdate: building request: %w", err)
	}
	if cfg.Token != "" && sameHost(cfg.BaseURL, target) {
		req.Header.Set("Authorization", "token "+cfg.Token)
	}
	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("selfupdate: GET %s: %w", target, err)
	}
	return resp, nil
}

func sameHost(base, target string) bool {
	b, errB := url.Parse(base)
	t, errT := url.Parse(target)
	return errB == nil && errT == nil && b.Host != "" && b.Host == t.Host
}

// stage downloads the binary next to the one it will replace, verifies its checksum, and sets its mode. The staged
// file sits in the same directory so the final rename stays on one filesystem.
func stage(ctx context.Context, cfg Config, exe string, bin, sum asset, signed *releasesign.ToolsRelease) (string, error) {
	want, err := fetchChecksum(ctx, cfg, sum)
	if err != nil {
		return "", err
	}
	pattern := "." + filepath.Base(exe) + "-update-*"
	if cfg.GOOS == "windows" {
		pattern += ".exe"
	}
	f, err := os.CreateTemp(filepath.Dir(exe), pattern)
	if err != nil {
		return "", fmt.Errorf("selfupdate: staging file beside %s: %w", exe, err)
	}
	staged := f.Name()
	fail := func(e error) (string, error) {
		_ = f.Close()
		_ = os.Remove(staged)
		return "", e
	}
	resp, err := get(ctx, cfg, bin.URL)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("selfupdate: downloading %s: HTTP %d", bin.Name, resp.StatusCode))
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBinaryBytes+1))
	if err != nil {
		return fail(fmt.Errorf("selfupdate: downloading %s: %w", bin.Name, err))
	}
	if n > maxBinaryBytes {
		return fail(fmt.Errorf("selfupdate: %s exceeds %d bytes", bin.Name, maxBinaryBytes))
	}
	if bin.Size > 0 && n != bin.Size {
		return fail(fmt.Errorf("selfupdate: %s is %d bytes, release says %d", bin.Name, n, bin.Size))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fail(fmt.Errorf("%w: %s got %s want %s", ErrChecksumMismatch, bin.Name, got, want))
	}
	if signed != nil {
		if err := releasesign.CheckToolsFile(*signed, bin.Name, [sha256.Size]byte(h.Sum(nil))); err != nil {
			return fail(fmt.Errorf("%w: %w", ErrSignedList, err))
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(staged)
		return "", fmt.Errorf("selfupdate: closing %s: %w", staged, err)
	}
	if err := os.Chmod(staged, modeFor(exe)); err != nil {
		_ = os.Remove(staged)
		return "", fmt.Errorf("selfupdate: setting mode on %s: %w", staged, err)
	}
	return staged, nil
}

// modeFor returns the permission bits of the binary being replaced, always executable.
func modeFor(exe string) fs.FileMode {
	if info, err := os.Stat(exe); err == nil {
		return info.Mode().Perm() | 0o111
	}
	return 0o755
}

// fetchChecksum reads a "<hex>" or "<hex>  <name>" checksum file and returns the lower-case digest.
func fetchChecksum(ctx context.Context, cfg Config, sum asset) (string, error) {
	resp, err := get(ctx, cfg, sum.URL)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("selfupdate: downloading %s: HTTP %d", sum.Name, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBytes))
	if err != nil {
		return "", fmt.Errorf("selfupdate: reading %s: %w", sum.Name, err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return "", fmt.Errorf("%w: %s is empty", ErrChecksumMissing, sum.Name)
	}
	digest := strings.ToLower(fields[0])
	if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("selfupdate: %s does not hold a sha256 digest", sum.Name)
	}
	return digest, nil
}

// resolveExe returns the binary to replace, following symlinks so the real file is swapped, not the link.
func resolveExe(cfg Config) (string, error) {
	exe := cfg.ExePath
	if exe == "" {
		p, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("selfupdate: locating the running binary: %w", err)
		}
		exe = p
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("selfupdate: resolving %s: %w", exe, err)
	}
	return resolved, nil
}

// runSmoke runs "<path> <args...>" and requires a zero exit within the smoke timeout.
func runSmoke(ctx context.Context, path string, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput() // #nosec G204 -- path is the staged download
	if err != nil {
		return fmt.Errorf("%s %s: %w (output %q)", filepath.Base(path), strings.Join(args, " "), err,
			strings.TrimSpace(string(out)))
	}
	return nil
}

// swapIn puts staged in place of exe and keeps the old binary as "<exe>.bak". On Unix the new file replaces the old
// with one atomic rename, after the old one is hard-linked to the backup name. Windows cannot overwrite a running
// executable but can rename it, so the old file is renamed aside first; a failed second step moves it back.
func swapIn(exe, staged string) (string, error) {
	backup := exe + ".bak"
	if err := os.Remove(backup); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("selfupdate: removing the previous backup %s: %w", backup, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Link(exe, backup); err == nil {
			if err := os.Rename(staged, exe); err != nil {
				_ = os.Remove(backup)
				return "", fmt.Errorf("selfupdate: replacing %s: %w", exe, err)
			}
			return backup, nil
		}
	}
	if err := os.Rename(exe, backup); err != nil {
		return "", fmt.Errorf("selfupdate: moving %s aside: %w", exe, err)
	}
	if err := os.Rename(staged, exe); err != nil {
		if rbErr := os.Rename(backup, exe); rbErr != nil {
			return "", fmt.Errorf("selfupdate: installing %s failed (%w) and the rollback failed too: %v", exe, err,
				rbErr)
		}
		return "", fmt.Errorf("selfupdate: installing %s: %w", exe, err)
	}
	return backup, nil
}

type semver struct{ major, minor, patch int }

// parseVersion reads "v1.2.3" or "1.2.3". Anything with a prerelease or build suffix, or a different shape, is
// rejected so a development build is never mistaken for a release.
func parseVersion(s string) (semver, bool) {
	parts := strings.Split(strings.TrimLeft(strings.TrimSpace(s), "v"), ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	var n [3]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || p != strconv.Itoa(v) {
			return semver{}, false
		}
		n[i] = v
	}
	return semver{n[0], n[1], n[2]}, true
}

func (a semver) newerThan(b semver) bool {
	if a.major != b.major {
		return a.major > b.major
	}
	if a.minor != b.minor {
		return a.minor > b.minor
	}
	return a.patch > b.patch
}
