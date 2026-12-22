package assets

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/platform"
)

// InstalledAsset describes one verified file in the cache.
type InstalledAsset struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// Unpacked is the directory holding the unpacked tree, when the asset has a
	// finished one. UnpackedFiles and UnpackedSize describe what is in it.
	Unpacked      string `json:"unpacked,omitempty"`
	UnpackedFiles int    `json:"unpacked_files,omitempty"`
	UnpackedSize  int64  `json:"unpacked_size,omitempty"`
}

// List reports the installed assets for one project/config generation. An
// empty (not yet populated) namespace is not an error.
func List(app, projectID, configHash string) ([]InstalledAsset, error) {
	probe, err := platform.AssetDir(app, projectID, configHash, "probe")
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(probe)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []InstalledAsset{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list assets: %w", err)
	}
	out := make([]InstalledAsset, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".reddington-tmp-") {
			continue
		}
		a, err := hashFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		describeUnpacked(&a)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// describeUnpacked fills the Unpacked fields when the asset has a finished
// unpacked tree: the tree exists and so does its stamp. A tree that an
// interrupted unpack left without a stamp is not reported.
func describeUnpacked(a *InstalledAsset) {
	dir := unpackedPath(a.Path, a.Name)
	if _, err := os.Stat(stampPath(a.Path, a.Name)); err != nil {
		return
	}
	var files int
	var size int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			files++
			size += info.Size()
		}
		return nil
	})
	if err != nil {
		return
	}
	a.Unpacked, a.UnpackedFiles, a.UnpackedSize = dir, files, size
}

func hashFile(path string) (InstalledAsset, error) {
	info, err := os.Stat(path)
	if err != nil {
		return InstalledAsset{}, fmt.Errorf("stat asset: %w", err)
	}
	if !info.Mode().IsRegular() {
		return InstalledAsset{}, fmt.Errorf("asset %q is not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: the path comes from listing the asset directory
	if err != nil {
		return InstalledAsset{}, fmt.Errorf("open asset: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return InstalledAsset{}, fmt.Errorf("hash asset: %w", err)
	}
	return InstalledAsset{
		Name: filepath.Base(path), Path: path,
		Size: info.Size(), SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func installedMatches(path, wantHash string, wantSize int64) (InstalledAsset, bool) {
	a, err := hashFile(path)
	if err != nil || a.Size != wantSize || a.SHA256 != wantHash {
		return InstalledAsset{}, false
	}
	return a, true
}
