// Command package builds a platform-neutral release archive for Reddington.
//
// It stages a client binary, an optional pinned asset manifest and the assets
// it references (downloaded and SHA-256/size verified), plus a short README,
// into a single .zip archive. The archive is the "full bundle": it runs with
// no network access. A thin-launcher archive is the same flow with no
// manifest, so the client fetches assets on first run.
//
// No OS branching lives here: archive/zip and net/http are portable, and the
// binary extension is chosen from --platform rather than from runtime.GOOS.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"

	"reddington/internal/assets"
)

func main() {
	client := flag.String("client", "", "path to the built client binary")
	manifestPath := flag.String("manifest", "", "path to a pinned assets.json (optional)")
	outDir := flag.String("out", ".", "output directory for the archive")
	name := flag.String("name", "reddington", "archive base name")
	platform := flag.String("platform", "windows", "target platform: windows, linux or darwin")
	quickstart := flag.String("quickstart", "", "path to a quickstart doc to include (optional)")
	flag.Parse()

	if *client == "" {
		fail("--client is required")
	}
	if _, err := os.Stat(*client); err != nil {
		fail("client binary not found: %v", err)
	}

	stage, err := os.MkdirTemp("", "reddington-package-*")
	if err != nil {
		fail("temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	binName := "reddington"
	if *platform == "windows" {
		binName = "reddington.exe"
	}
	if err := copyFile(*client, filepath.Join(stage, binName)); err != nil {
		fail("stage client: %v", err)
	}
	if *platform != "windows" {
		// The packaged client must be executable by its user.
		if err := os.Chmod(filepath.Join(stage, binName), 0o755); err != nil { //nolint:gosec // G302: an executable needs its execute bit
			fail("chmod client: %v", err)
		}
	}

	if *manifestPath != "" {
		data, err := os.ReadFile(*manifestPath)
		if err != nil {
			fail("read manifest: %v", err)
		}
		parsed, err := assets.ParseManifest(data)
		if err != nil {
			fail("parse manifest: %v", err)
		}
		manifestDest := filepath.Join(stage, ".reddington", "assets.json")
		if err := os.MkdirAll(filepath.Dir(manifestDest), 0o750); err != nil {
			fail("mkdir manifest dir: %v", err)
		}
		if err := os.WriteFile(manifestDest, data, 0o644); err != nil { //nolint:gosec // G306: bundle files are meant to be readable by whoever unpacks the bundle
			fail("write manifest: %v", err)
		}
		for _, a := range parsed {
			if err := fetchAndStage(stage, a); err != nil {
				fail("asset %s: %v", a.Name, err)
			}
		}
		// Offline manifest: relative refs resolved by FileFetcher against assets_root.
		offline := make([]assets.AssetManifest, len(parsed))
		copy(offline, parsed)
		for i := range offline {
			offline[i].URL = offline[i].Name
		}
		offData, err := json.MarshalIndent(offline, "", "  ")
		if err != nil {
			fail("marshal offline manifest: %v", err)
		}
		offDest := filepath.Join(stage, ".reddington", "assets.local.json")
		if err := os.WriteFile(offDest, offData, 0o644); err != nil { //nolint:gosec // G306: bundle files are meant to be readable by whoever unpacks the bundle
			fail("write offline manifest: %v", err)
		}
	}

	if *quickstart != "" {
		if data, err := os.ReadFile(*quickstart); err == nil {
			_ = os.WriteFile(filepath.Join(stage, "QUICKSTART.md"), data, 0o644) //nolint:gosec // G306: bundle files are meant to be readable by whoever unpacks the bundle
		}
	}
	readme := fmt.Sprintf(`Reddington %s bundle

Thin launcher plus %d pinned assets. The target is not bundled: supply your
own legally obtained copy (the ROM or executable the project names) and pass
it with --target.

Start the client:
  %s --repo <decomp repo url> --once --target <path to your copy>

See QUICKSTART.md for the full contributor walkthrough.
`, *name, countAssets(*manifestPath), binName)
	_ = os.WriteFile(filepath.Join(stage, "README.txt"), []byte(readme), 0o644) //nolint:gosec // G306: bundle files are meant to be readable by whoever unpacks the bundle

	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		fail("mkdir out: %v", err)
	}
	archive := filepath.Join(*outDir, *name+".zip")
	if err := zipDir(stage, archive); err != nil {
		fail("zip: %v", err)
	}
	fmt.Printf("wrote %s\n", archive)
}

func countAssets(manifestPath string) int {
	if manifestPath == "" {
		return 0
	}
	data, err := os.ReadFile(manifestPath) //nolint:gosec // G304: the manifest path is a command-line flag
	if err != nil {
		return 0
	}
	parsed, err := assets.ParseManifest(data)
	if err != nil {
		return 0
	}
	return len(parsed)
}

func fetchAndStage(stage string, a assets.AssetManifest) error {
	resp, err := http.Get(a.URL)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if int64(len(data)) != a.Size {
		return fmt.Errorf("size mismatch: got %d, want %d", len(data), a.Size)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != a.SHA256 {
		return fmt.Errorf("sha256 mismatch")
	}
	assetsDir := filepath.Join(stage, "assets")
	if err := os.MkdirAll(assetsDir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(assetsDir, a.Name), data, 0o644); err != nil { //nolint:gosec // G306: bundle files are meant to be readable by whoever unpacks the bundle
		return err
	}
	// Record provenance alongside the bytes.
	meta, _ := json.MarshalIndent(map[string]any{
		"name": a.Name, "url": a.URL, "sha256": a.SHA256, "size": a.Size,
	}, "", "  ")
	return os.WriteFile(filepath.Join(assetsDir, a.Name+".sha256"), meta, 0o644) //nolint:gosec // G306: bundle files are meant to be readable by whoever unpacks the bundle
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // G304: src is the client binary named on the command line
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst) //nolint:gosec // G304: dst is a path inside the staging directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func zipDir(src, dst string) error {
	out, err := os.Create(dst) //nolint:gosec // G304: dst is the output archive named on the command line
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)

	var files []string
	err = filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		_ = zw.Close()
		_ = out.Close()
		return err
	}
	sort.Strings(files)
	for _, rel := range files {
		if err := addFileToZip(zw, filepath.Join(src, filepath.FromSlash(rel)), rel); err != nil {
			_ = zw.Close()
			_ = out.Close()
			return err
		}
	}
	// Closing the zip writes the central directory, so its error is the archive's error.
	if err := zw.Close(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func addFileToZip(zw *zip.Writer, src, rel string) error {
	f, err := os.Open(src) //nolint:gosec // G304: src is a file found by walking the staging directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	hdr.Name = rel
	hdr.Method = zip.Deflate
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

func fail(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "package: "+format+"\n", args...)
	os.Exit(1)
}
