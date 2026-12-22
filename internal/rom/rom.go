// Package rom verifies a contributor-supplied ROM against the known-good hash
// set declared by a project config. ROM bytes are streamed, never copied into
// the user data dir and never sent to the server; only the fingerprint is
// recorded locally.
package rom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/platform"
)

// Declaration is the public ROM requirement from .reddington/config.toml.
type Declaration struct {
	Name   string
	Hashes []string
}

// Resolution is the local fingerprint of a verified ROM. It contains a path
// and hashes only - never ROM bytes.
type Resolution struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Verify streams the file at path and accepts it when its SHA-256 appears in
// the declared known-good set. A directory, a missing file or a malformed
// declaration is refused. The ROM is never copied or modified.
func Verify(path string, decl Declaration) (Resolution, error) {
	if decl.Name == "" {
		return Resolution{}, errors.New("rom: declaration has no name")
	}
	for _, declared := range decl.Hashes {
		if !validHash(declared) {
			return Resolution{}, fmt.Errorf("rom: declared sha256 %q is not 64 lowercase hex chars", declared)
		}
	}
	if len(decl.Hashes) == 0 {
		return Resolution{}, errors.New("rom: declaration has no known-good hashes")
	}
	if strings.TrimSpace(path) == "" {
		return Resolution{}, errors.New("rom: empty ROM path")
	}
	f, err := os.Open(path) //nolint:gosec // G304: the ROM path is the contributor's own file, passed by the contributor
	if err != nil {
		return Resolution{}, fmt.Errorf("rom: open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Resolution{}, fmt.Errorf("rom: stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return Resolution{}, fmt.Errorf("rom: %q is not a regular file", path)
	}
	sum, err := streamHash(f, sha256.New())
	if err != nil {
		return Resolution{}, err
	}
	got := hex.EncodeToString(sum)
	if !accepted(got, decl.Hashes) {
		return Resolution{}, fmt.Errorf("rom: hash mismatch: %s is not one of the %d declared known-good hashes", got, len(decl.Hashes))
	}
	return Resolution{Name: decl.Name, Path: filepath.Clean(path), SHA256: got, Size: info.Size()}, nil
}

func accepted(got string, hashes []string) bool {
	for _, h := range hashes {
		if got == h {
			return true
		}
	}
	return false
}

func validHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func streamHash(r io.Reader, h hash.Hash) ([]byte, error) {
	if _, err := io.Copy(h, r); err != nil {
		return nil, fmt.Errorf("rom: hash stream: %w", err)
	}
	return h.Sum(nil), nil
}

// Save records a verified ROM fingerprint atomically with owner-only
// permissions. Only the Resolution struct is written.
func Save(path string, r Resolution) error {
	if r.SHA256 == "" || !validHash(r.SHA256) || r.Path == "" {
		return errors.New("rom: refusing to record an unverified resolution")
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return platform.WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// Load reads a recorded fingerprint. A missing record is an empty resolution,
// not an error; a malformed one fails closed.
func Load(path string) (Resolution, error) {
	var r Resolution
	data, err := os.ReadFile(path) //nolint:gosec // G304: the record path is chosen by the caller
	if os.IsNotExist(err) {
		return r, nil
	}
	if err != nil {
		return r, fmt.Errorf("rom: read record: %w", err)
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("rom: malformed record: %w", err)
	}
	return r, nil
}
