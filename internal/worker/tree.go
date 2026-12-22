package worker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxTreeFiles     = 10000
	maxTreeFileBytes = 4 << 20
)

// skippedTreeDirs are never part of a candidate base tree: they are local
// state, dependency caches or this project's own configuration, not source.
var skippedTreeDirs = map[string]bool{
	".git":         true,
	".reddington":  true,
	"node_modules": true,
}

// LoadTree reads a contributor's local checkout into a deterministic map of
// slash-separated relative paths to file bytes. Symlinks, devices and other
// non-regular files are ignored. The size caps fail closed so a hostile tree
// cannot exhaust memory before a lease is even claimed.
func LoadTree(root string) (map[string][]byte, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("worker: base tree path required")
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("worker: stat base tree: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("worker: base tree is not a directory")
	}
	files := make(map[string][]byte)
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && skippedTreeDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") {
			return fmt.Errorf("worker: unsafe tree path %q", rel)
		}
		meta, err := entry.Info()
		if err != nil {
			return err
		}
		if meta.Size() > maxTreeFileBytes {
			return fmt.Errorf("worker: tree file %q exceeds %d bytes", rel, maxTreeFileBytes)
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: path is a regular file found by walking the contributor's own tree, with size and count caps above
		if err != nil {
			return err
		}
		if len(files) >= maxTreeFiles {
			return fmt.Errorf("worker: tree has more than %d files", maxTreeFiles)
		}
		files[rel] = data
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("worker: walk base tree: %w", err)
	}
	if len(files) == 0 {
		return nil, errors.New("worker: base tree has no regular files")
	}
	return files, nil
}

// treeHash fingerprints only the files the generator actually sees. Paths and
// bodies are length-prefixed, so no path or content can forge a field boundary.
func treeHash(files map[string][]byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("v1"))
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(path)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(path))
		binary.BigEndian.PutUint64(size[:], uint64(len(files[path])))
		_, _ = h.Write(size[:])
		_, _ = h.Write(files[path])
	}
	return hex.EncodeToString(h.Sum(nil))
}
