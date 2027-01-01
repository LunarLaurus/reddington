// Command releasezips builds the release zips of the Reddington client binaries.
//
// For each platform it cross-compiles the contributor commands with CGO_ENABLED=0, -trimpath and a fixed -ldflags, then
// writes one zip holding the binaries, LICENSE, NOTICE and a short README.txt, plus a <zip>.sha256 file in
// `sha256sum -c` format. The zip is deterministic: entries are sorted, carry a fixed time and fixed modes, so the same
// sources and Go toolchain give the same bytes.
//
// CI runs it on a release tag (see .gitea/workflows/release.yml). It can be run by hand to check what CI will build.
//
// With --attach it builds nothing: it puts the zips and .sha256 files of --out on the existing release of --tag through the
// Gitea API (token in the RELEASE_TOKEN variable). A file the release already holds is replaced, so a failed job can be
// rerun.
package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// commands are the contributor commands under cmd/ that go into every zip.
var commands = []string{"reddington", "reddington-worker", "reddington-config-check"}

// docFiles are the repository files copied into every zip, next to the generated README.txt.
var docFiles = []string{"LICENSE", "NOTICE"}

// fixedTime is the modification time of every zip entry, so that the archive does not depend on the build time.
var fixedTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// entry is one file in a zip.
type entry struct {
	name       string
	data       []byte
	executable bool
}

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("out", "dist", "output directory")
	tag := flag.String("tag", "", "release tag, such as v0.73.0; when set it must equal VERSION")
	platforms := flag.String("platforms", "windows/amd64,linux/amd64", "comma-separated GOOS/GOARCH targets")
	attachMode := flag.Bool("attach", false, "do not build: attach the zips and .sha256 files in --out to the release of --tag")
	api := flag.String("api", "", "with --attach: the repository's API root, such as https://gitea.example/api/v1/repos/owner/repo")
	flag.Parse()

	if *attachMode {
		if *tag == "" || *api == "" {
			fmt.Fprintln(os.Stderr, "releasezips: --attach needs --tag and --api")
			os.Exit(2)
		}
		client := &http.Client{Timeout: 10 * time.Minute}
		if err := attach(context.Background(), client, *api, os.Getenv(tokenEnv), *tag, *out); err != nil {
			fmt.Fprintf(os.Stderr, "releasezips: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := run(*root, *out, *tag, strings.Split(*platforms, ",")); err != nil {
		fmt.Fprintf(os.Stderr, "releasezips: %v\n", err)
		os.Exit(1)
	}
}

// run builds and packs every platform.
func run(root, out, tag string, platforms []string) error {
	raw, err := os.ReadFile(filepath.Join(root, "VERSION")) //nolint:gosec // G304: path under the repository root
	if err != nil {
		return fmt.Errorf("read VERSION: %w", err)
	}
	version := strings.TrimSpace(string(raw))
	if err := checkVersion(tag, version); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	for _, platform := range platforms {
		goos, goarch, ok := strings.Cut(strings.TrimSpace(platform), "/")
		if !ok || goos == "" || goarch == "" {
			return fmt.Errorf("platform %q must look like linux/amd64", platform)
		}
		zipPath, err := buildPlatform(root, out, version, goos, goarch)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", goos, goarch, err)
		}
		fmt.Printf("wrote %s\n", zipPath)
	}
	return nil
}

// checkVersion fails when a tag is given and does not name the version in the VERSION file.
func checkVersion(tag, version string) error {
	if version == "" {
		return fmt.Errorf("VERSION is empty")
	}
	if tag != "" && tag != "v"+version {
		return fmt.Errorf("tag %s does not match VERSION %s", tag, version)
	}
	return nil
}

// ldflags is the fixed linker flag set. -s -w drop symbol and DWARF tables and -buildid= removes the build id, none of
// which carry the build time. -X stamps the version into package main of a command that declares `var version`.
func ldflags(version string) string {
	return "-s -w -buildid= -X main.version=" + version
}

// zipBase is the name of a zip without its extension, which is also its single top-level directory.
func zipBase(version, goos, goarch string) string {
	return fmt.Sprintf("reddington-v%s-%s-%s", version, goos, goarch)
}

// buildPlatform compiles the commands for one platform and writes its zip and sha256 file.
func buildPlatform(root, out, version, goos, goarch string) (string, error) {
	var entries []entry
	for _, command := range commands {
		name := command
		if goos == "windows" {
			name += ".exe"
		}
		data, err := compile(root, command, version, goos, goarch)
		if err != nil {
			return "", fmt.Errorf("build %s: %w", command, err)
		}
		entries = append(entries, entry{name: name, data: data, executable: goos != "windows"})
	}
	for _, doc := range docFiles {
		data, err := os.ReadFile(filepath.Join(root, doc)) //nolint:gosec // G304: fixed names under the repository root
		if err != nil {
			return "", err
		}
		entries = append(entries, entry{name: doc, data: data})
	}
	stores, err := storeEntries(root)
	if err != nil {
		return "", err
	}
	entries = append(entries, stores...)
	entries = append(entries, entry{name: "README.txt", data: []byte(readme(version, goos, zipBase(version, goos, goarch)))})

	base := zipBase(version, goos, goarch)
	zipPath := filepath.Join(out, base+".zip")
	sum, err := writeZip(zipPath, base, entries)
	if err != nil {
		return "", err
	}
	line := fmt.Sprintf("%s  %s.zip\n", sum, base)
	if err := os.WriteFile(zipPath+".sha256", []byte(line), 0o644); err != nil { //nolint:gosec // G306: a public checksum file
		return "", err
	}
	return zipPath, nil
}

// storeEntries are the committed signature stores, at the same paths, so that they lie beside the unpacked binaries.
func storeEntries(root string) ([]entry, error) {
	files, err := filepath.Glob(filepath.Join(root, "signatures", "*", "*.sig.gz"))
	if err != nil {
		return nil, err
	}
	var entries []entry
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // G304: a file found under the repository root
		if err != nil {
			return nil, err
		}
		name, err := filepath.Rel(root, file)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry{name: filepath.ToSlash(name), data: data})
	}
	return entries, nil
}

// compile builds one command for one platform and returns the binary.
func compile(root, command, version, goos, goarch string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "releasezips-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	target := filepath.Join(tmp, command)
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags(version), //nolint:gosec // G204: fixed arguments
		"-o", target, "./cmd/"+command)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch, "GOFLAGS=")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return os.ReadFile(target) //nolint:gosec // G304: a file this function just built
}

// readme is the text of README.txt for one platform.
func readme(version, goos, base string) string {
	exe := ""
	run := "./"
	if goos == "windows" {
		exe = ".exe"
		run = ".\\"
	}
	return fmt.Sprintf(`Reddington %[1]s

This archive holds the command-line client programs. Nothing is installed: unpack it anywhere and run them from there.

  reddington%[2]s               set up a project's pinned assets and check your copy of the target
  reddington-worker%[2]s        lease, generate and submit work for a project
  reddington-config-check%[2]s  check a project's committed Reddington files

Start the client:

  %[3]sreddington%[2]s --repo <decomp repository URL> --target <path to your own copy of the target>

The target (a ROM or an executable) is not included. Supply your own legally obtained copy. See docs/client.md in the
source repository for the flags and what stays on your machine.

Check the download against the .sha256 file published next to the archive:

  sha256sum -c %[4]s.zip.sha256

The signatures directory holds the signature stores that reddington x86gate identify reads. Keep it beside the programs.

LICENSE and NOTICE are the licence of this software (Apache License 2.0).
`, version, exe, run, base)
}

// writeZip writes the entries under the directory base, sorted by name, and returns the sha256 of the zip as hex.
func writeZip(path, base string, entries []entry) (string, error) {
	sorted := append([]entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	file, err := os.Create(path) //nolint:gosec // G304: the output path named on the command line
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	writer := zip.NewWriter(io.MultiWriter(file, hash))
	for _, item := range sorted {
		header := &zip.FileHeader{Name: base + "/" + item.name, Method: zip.Deflate, Modified: fixedTime}
		if item.executable {
			header.SetMode(0o755)
		} else {
			header.SetMode(0o644)
		}
		part, err := writer.CreateHeader(header)
		if err != nil {
			_ = file.Close()
			return "", err
		}
		if _, err := part.Write(item.data); err != nil {
			_ = file.Close()
			return "", err
		}
	}
	if err := writer.Close(); err != nil {
		_ = file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
