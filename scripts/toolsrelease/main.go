// Command toolsrelease builds the release binaries of reddington and puts a signed release on the public mirror.
//
//	toolsrelease build   --tag v0.88.0 --out dist [--twice]
//	toolsrelease publish --tag v0.88.0 --dir dist --repo LunarLaurus/reddington
//
// build cross-compiles ./cmd/reddington for Windows amd64, Linux amd64 and macOS arm64 with CGO_ENABLED=0, -trimpath,
// -buildvcs=false and a fixed -ldflags that carry no build date, so the same sources and Go toolchain give the same bytes. It
// writes each binary, a <binary>.sha256 file in `sha256sum -c` format and tools-draft.json, the draft of the tools release
// file that `reddington-release sign` signs. With --twice it builds everything a second time and fails if one byte differs.
// build never signs and never uploads.
// It also packs the committed signature stores into reddington-<tag>-signatures.zip, which has its own .sha256 file and
// line in the draft: unpacked beside a binary, it gives identify and survey their stores.
//
// publish puts the files of --dir (the binaries, the zip of signature stores, their .sha256 files, the signed release
// file and its .sig) on a GitHub Release of --tag in --repo. It creates the release as a draft, uploads every file and only then publishes it, so a failed
// run leaves no half release. A release that is already published with exactly these files is left alone; one with other
// files is an error. A draft left by an earlier failed run is replaced. The token is in the environment variable named by
// --token-env (MIRROR_GITHUB_TOKEN), never in a flag, a URL or any output.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// target is one platform the binaries are built for.
type target struct{ goos, goarch, suffix string }

// targets are the platforms of a release: Windows amd64, Linux amd64 and macOS arm64.
var targets = []target{{"linux", "amd64", ""}, {"darwin", "arm64", ""}, {"windows", "amd64", ".exe"}}

// draftName is the draft of the tools release file; releaseName and signatureName are what the signed file is called.
const draftName = "tools-draft.json"

// tagPattern is the form of a release tag.
var tagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: toolsrelease build|publish [flags]")
		return 2
	}
	switch args[0] {
	case "build":
		return runBuild(args[1:], stdout, stderr)
	case "publish":
		return runPublish(args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "toolsrelease: unknown command %q\n", args[0])
	return 2
}

// assetName is the file name of the binary for a tag and a target.
func assetName(tag string, t target) string {
	return fmt.Sprintf("reddington-%s-%s-%s%s", tag, t.goos, t.goarch, t.suffix)
}

// storesName is the file name of the zip of signature stores for a tag.
func storesName(tag string) string { return "reddington-" + tag + "-signatures.zip" }

// releaseName and signatureName are the names of the signed tools release file and of its signature.
func releaseName(tag string) string   { return "reddington-" + tag + "-release.json" }
func signatureName(tag string) string { return releaseName(tag) + ".sig" }

func runBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolsrelease build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root")
	out := fs.String("out", "dist", "output directory")
	tag := fs.String("tag", "", "release tag, such as v0.88.0; it must equal VERSION")
	twice := fs.Bool("twice", false, "build everything a second time and fail if a byte differs")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	version, err := checkTag(*root, *tag)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
		return 2
	}
	if err := os.MkdirAll(*out, 0o755); err != nil { //nolint:gosec // G301: a build output folder
		_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
		return 1
	}
	sums, err := buildAll(*root, *out, *tag)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
		return 1
	}
	if *twice {
		again, err := os.MkdirTemp("", "toolsrelease-twice-*")
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
			return 1
		}
		defer func() { _ = os.RemoveAll(again) }()
		second, err := buildAll(*root, again, *tag)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
			return 1
		}
		for name, sum := range sums {
			if second[name] != sum {
				_, _ = fmt.Fprintf(stderr, "toolsrelease: %s is not reproducible: %s then %s\n", name, sum, second[name])
				return 1
			}
		}
		_, _ = fmt.Fprintln(stdout, "reproducible: a second build gave the same bytes for every file")
	}
	if err := writeDraft(*out, version, *tag, sums); err != nil {
		_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
		return 1
	}
	names := make([]string, 0, len(sums))
	for name := range sums {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		_, _ = fmt.Fprintf(stdout, "%s  %s\n", sums[name], name)
	}
	return 0
}

// checkTag fails when the tag is not vMAJOR.MINOR.PATCH or does not name the version in the VERSION file.
func checkTag(root, tag string) (string, error) {
	if !tagPattern.MatchString(tag) {
		return "", fmt.Errorf("--tag %q is not vMAJOR.MINOR.PATCH", tag)
	}
	data, err := os.ReadFile(filepath.Join(root, "VERSION")) //nolint:gosec // G304: a fixed name under the root
	if err != nil {
		return "", err
	}
	if version := strings.TrimSpace(string(data)); "v"+version != tag {
		return "", fmt.Errorf("tag %s does not match VERSION %s", tag, version)
	}
	return strings.TrimPrefix(tag, "v"), nil
}

// ldflags is the fixed linker flag set: -s -w drop the symbol and DWARF tables and -buildid= removes the build id; -X
// stamps the release's version, which reddington prints and compares when it updates itself. None of them carries
// the build time.
func ldflags(tag string) string {
	return "-s -w -buildid= -X main.version=" + strings.TrimPrefix(tag, "v")
}

// buildAll builds every target and the zip of signature stores into dir and returns the SHA-256 of each by file name.
func buildAll(root, dir, tag string) (map[string]string, error) {
	sums := map[string]string{}
	for _, t := range targets {
		name := assetName(tag, t)
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags(tag), //nolint:gosec // G204: fixed arguments
			"-o", filepath.Join(dir, name), "./cmd/reddington")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.goos, "GOARCH="+t.goarch, "GOFLAGS=")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("build %s: %w", name, err)
		}
		sum, err := writeChecksum(dir, name)
		if err != nil {
			return nil, err
		}
		sums[name] = sum
	}
	name := storesName(tag)
	if err := zipStores(root, filepath.Join(dir, name)); err != nil {
		return nil, fmt.Errorf("pack %s: %w", name, err)
	}
	sum, err := writeChecksum(dir, name)
	if err != nil {
		return nil, err
	}
	sums[name] = sum
	return sums, nil
}

// writeChecksum writes NAME.sha256 beside a file of dir, in `sha256sum -c` form, and returns the digest.
func writeChecksum(dir, name string) (string, error) {
	sum, err := fileSHA256(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	line := fmt.Sprintf("%s  %s\n", sum, name)
	return sum, os.WriteFile(filepath.Join(dir, name+".sha256"), []byte(line), 0o644) //nolint:gosec // G306: a public checksum file
}

// zipStores packs signatures/*/*.sig.gz of root at the same paths, so that unpacking beside a binary puts them where it
// looks. The entries are in name order, stored as they are (they are compressed already) and carry no time, so the same
// stores give the same bytes. A repository with no store is an error.
func zipStores(root, out string) error {
	files, err := filepath.Glob(filepath.Join(root, "signatures", "*", "*.sig.gz"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("there is no signature store under signatures/")
	}
	sort.Strings(files)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // G304: a file found under the repository root
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: filepath.ToSlash(name), Method: zip.Store})
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644) //nolint:gosec // G306: a public release file
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a file this command built
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// draft is the draft of the tools release file. `reddington-release sign` fills in the type and the key id and sorts the files.
type draft struct {
	Files   []draftFile `json:"files"`
	Version string      `json:"version"`
}

type draftFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

func writeDraft(dir, version, tag string, sums map[string]string) error {
	d := draft{Version: version}
	var names []string
	for _, t := range targets {
		names = append(names, assetName(tag, t))
	}
	names = append(names, storesName(tag))
	for _, name := range names {
		d.Files = append(d.Files, draftFile{name, sums[name]})
	}
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, draftName), append(data, '\n'), 0o644) //nolint:gosec // G306: a public draft
}

// ---- publish ----

// maxResponse bounds what is read back from the server.
const maxResponse = 4 << 20

func runPublish(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolsrelease publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tag := fs.String("tag", "", "release tag, such as v0.88.0")
	dir := fs.String("dir", "dist", "folder with the binaries, the .sha256 files, the release file and its .sig")
	repo := fs.String("repo", "", "the GitHub repository, owner/name")
	api := fs.String("api", "https://api.github.com", "the GitHub API root")
	tokenEnv := fs.String("token-env", "MIRROR_GITHUB_TOKEN", "the environment variable that holds the token")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	if !tagPattern.MatchString(*tag) || *repo == "" {
		_, _ = fmt.Fprintln(stderr, "toolsrelease: publish needs --tag vMAJOR.MINOR.PATCH and --repo owner/name")
		return 2
	}
	token := os.Getenv(*tokenEnv)
	if token == "" {
		_, _ = fmt.Fprintf(stderr, "toolsrelease: the environment variable %s is empty\n", *tokenEnv)
		return 2
	}
	files, err := publishFiles(*dir, *tag)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
		return 1
	}
	client := &client{api: strings.TrimRight(*api, "/"), repo: *repo, token: token, http: &http.Client{Timeout: 5 * time.Minute}}
	msg, err := client.publish(context.Background(), *tag, files)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "toolsrelease:", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, msg)
	return 0
}

// publishFiles lists the files of a release, sorted by name: the three binaries and the zip of signature stores, each
// with its .sha256 file, the release file and its signature. A missing one is an error: nothing half signed is ever published.
func publishFiles(dir, tag string) ([]string, error) {
	var names []string
	for _, t := range targets {
		names = append(names, assetName(tag, t), assetName(tag, t)+".sha256")
	}
	names = append(names, storesName(tag), storesName(tag)+".sha256", releaseName(tag), signatureName(tag))
	sort.Strings(names)
	var paths []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is missing from %s", n, dir)
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// client talks to the GitHub API.
type client struct {
	api, repo, token string
	http             *http.Client
}

// ghRelease and ghAsset are the parts of the API's answers this command needs.
type ghRelease struct {
	ID        int64     `json:"id"`
	Draft     bool      `json:"draft"`
	UploadURL string    `json:"upload_url"`
	Assets    []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name string `json:"name"`
}

// do sends a request with the token and returns the status and the body. The token goes in a header only.
func (c *client) do(ctx context.Context, method, target string, body io.Reader, contentType string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "reddington-toolsrelease")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, errors.New(method + " " + redact(err.Error(), c.token))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	return resp.StatusCode, data, err
}

// redact removes the token from a text that may name it.
func redact(text, token string) string { return strings.ReplaceAll(text, token, "***") }

func (c *client) fail(what string, status int, body []byte) error {
	text := strings.TrimSpace(redact(string(body), c.token))
	if len(text) > 300 {
		text = text[:300]
	}
	return fmt.Errorf("%s: HTTP %d %s", what, status, text)
}

// publish makes the release of tag hold files. It returns a one-line report.
func (c *client) publish(ctx context.Context, tag string, files []string) (string, error) {
	want := map[string]bool{}
	for _, f := range files {
		want[filepath.Base(f)] = true
	}
	status, body, err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/releases/tags/%s", c.api, c.repo, url.PathEscape(tag)), nil, "")
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusOK:
		var existing ghRelease
		if err := json.Unmarshal(body, &existing); err != nil {
			return "", fmt.Errorf("the release of %s: %w", tag, err)
		}
		if !existing.Draft {
			have := map[string]bool{}
			for _, a := range existing.Assets {
				have[a.Name] = true
			}
			if len(have) == len(want) && sameSet(have, want) {
				return fmt.Sprintf("release %s is already published with these %d files; nothing was uploaded", tag, len(want)), nil
			}
			return "", fmt.Errorf("release %s is already published with other files; it is never changed", tag)
		}
		// A draft left by a failed run is replaced, never completed: its files may be partial.
		if status, body, err := c.do(ctx, http.MethodDelete, fmt.Sprintf("%s/repos/%s/releases/%d", c.api, c.repo, existing.ID), nil, ""); err != nil {
			return "", err
		} else if status != http.StatusNoContent {
			return "", c.fail("delete the earlier draft", status, body)
		}
	case http.StatusNotFound:
	default:
		return "", c.fail("look for the release of "+tag, status, body)
	}

	payload, err := json.Marshal(map[string]any{"tag_name": tag, "name": "reddington " + tag, "draft": true,
		"body": "The reddington binaries of " + tag + " and a zip of signature stores to unpack beside them, with a SHA-256 for each " +
			"and a release file signed with Reddington's release key. " +
			"See docs/release-signing.md on how to verify a download."})
	if err != nil {
		return "", err
	}
	status, body, err = c.do(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/releases", c.api, c.repo), bytes.NewReader(payload), "application/json")
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", c.fail("create the draft release", status, body)
	}
	var created ghRelease
	if err := json.Unmarshal(body, &created); err != nil {
		return "", fmt.Errorf("the draft release: %w", err)
	}
	uploadBase, _, _ := strings.Cut(created.UploadURL, "{")
	if uploadBase == "" {
		return "", errors.New("the draft release has no upload URL")
	}
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // G304: a file of the release folder
		if err != nil {
			return "", err
		}
		status, body, err := c.do(ctx, http.MethodPost, uploadBase+"?name="+url.QueryEscape(filepath.Base(f)), bytes.NewReader(data),
			"application/octet-stream")
		if err != nil {
			return "", err
		}
		if status != http.StatusCreated {
			return "", c.fail("upload "+filepath.Base(f), status, body)
		}
	}
	patch, err := json.Marshal(map[string]any{"draft": false, "make_latest": "false"})
	if err != nil {
		return "", err
	}
	status, body, err = c.do(ctx, http.MethodPatch, fmt.Sprintf("%s/repos/%s/releases/%d", c.api, c.repo, created.ID), bytes.NewReader(patch), "application/json")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", c.fail("publish the release", status, body)
	}
	return fmt.Sprintf("published release %s with %d files", tag, len(files)), nil
}

func sameSet(a, b map[string]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	for k := range b {
		if !a[k] {
			return false
		}
	}
	return true
}
