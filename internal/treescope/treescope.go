// Package treescope decides which files of a checkout a func-bytes project looks at.
//
// A func-bytes project is matched one function at a time, and the gate compiles one declared source. Everything else in a
// fresh clone (the matching kit, tests, tools, docs, the git directory) is not part of that job, and must not be read,
// hashed, copied into a scratch tree or handed to the gate's scan. This package is the single definition of that scope, used
// by the worker, the agent bridge and the trusted verifier, so the three cannot disagree.
//
// The scope is the regular files under src/ and include/, the src/ folder of the declared source's program when it has a
// folder of its own (targets/<version>/<prefix>/src or shared/<prefix>/src), and the declared source wherever it is. Links
// and other non-regular files are never part of it. ROM projects do not use this package.
package treescope

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// MaxFiles is the most files a scope may hold.
	MaxFiles = 10000
	// MaxFileBytes is the largest file a scope may hold.
	MaxFileBytes = 4 << 20
)

// Dirs are the top-level directories that are in scope. Making them configurable is left for later.
var Dirs = []string{"src", "include"}

// programSource finds the source folder of a program that has a folder of its own.
var programSource = regexp.MustCompile(`^((?:targets/[^/]+|shared)/[^/]+/src)/`)

// Folders are the directories in scope for a function whose declared source is source.
func Folders(source string) []string {
	if m := programSource.FindStringSubmatch(source); m != nil {
		return append(append([]string(nil), Dirs...), m[1])
	}
	return Dirs
}

// InScope reports whether a slash-separated path relative to the tree root is in scope for a function whose declared source
// is source: it is the source itself, or it lies under one of Folders.
func InScope(rel, source string) bool {
	if rel == "" {
		return false
	}
	if rel == source {
		return true
	}
	for _, dir := range Folders(source) {
		if strings.HasPrefix(rel, dir+"/") {
			return true
		}
	}
	return false
}

// checkSource refuses a declared source that is not a plain relative path inside the tree.
func checkSource(source string) error {
	if source == "" || strings.ContainsAny(source, `\:`) || !fs.ValidPath(source) || source == "." {
		return fmt.Errorf("treescope: declared source %q is not a plain relative path inside the tree", source)
	}
	return nil
}

// CheckPatch refuses a patch (a map of slash-separated relative paths to bytes) that touches any path outside the scope.
// The error names the first offending path in sorted order.
func CheckPatch(patch map[string][]byte, source string) error {
	if err := checkSource(source); err != nil {
		return err
	}
	var bad []string
	for rel := range patch {
		if strings.ContainsAny(rel, `\:`) || !fs.ValidPath(rel) || !InScope(rel, source) {
			bad = append(bad, rel)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	first := bad[0]
	for _, rel := range bad[1:] {
		if rel < first {
			first = rel
		}
	}
	return fmt.Errorf("treescope: the patch touches %q, which is outside the scope (src/, include/ and the declared source %q)", first, source)
}

// Load reads the scope of the checkout at root into a map of slash-separated relative paths to bytes. Links and other
// non-regular files are ignored. The caps fail closed, so a hostile tree cannot exhaust memory.
func Load(root, source string) (map[string][]byte, error) {
	return load(root, source, MaxFiles, MaxFileBytes)
}

func load(root, source string, maxFiles int, maxBytes int64) (map[string][]byte, error) {
	files := make(map[string][]byte)
	err := walk(root, source, func(rel, path string, info fs.FileInfo) error {
		if info.Size() > maxBytes {
			return fmt.Errorf("treescope: file %q exceeds %d bytes", rel, maxBytes)
		}
		if len(files) >= maxFiles {
			return fmt.Errorf("treescope: the scope has more than %d files", maxFiles)
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: path is a regular file found by walking the checkout, with caps above
		if err != nil {
			return err
		}
		files[rel] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("treescope: the scope has no regular files")
	}
	return files, nil
}

// Copy writes the scope of the checkout at src into dst, with the same caps and rules as Load. dst must exist.
func Copy(src, dst, source string) error {
	count := 0
	return walk(src, source, func(rel, path string, info fs.FileInfo) error {
		if info.Size() > MaxFileBytes {
			return fmt.Errorf("treescope: file %q exceeds %d bytes", rel, MaxFileBytes)
		}
		if count >= MaxFiles {
			return fmt.Errorf("treescope: the scope has more than %d files", MaxFiles)
		}
		count++
		data, err := os.ReadFile(path) //nolint:gosec // G304: path is a regular file found by walking the checkout, with caps above
		if err != nil {
			return err
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600) //nolint:gosec // G703: target is built from a relative path inside the scope
	})
}

// walk calls visit for every regular file of the scope. It does not descend into a directory that cannot hold one.
func walk(root, source string, visit func(rel, path string, info fs.FileInfo) error) error {
	if err := checkSource(source); err != nil {
		return err
	}
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("treescope: stat the tree: %w", err)
	}
	if !info.IsDir() {
		return errors.New("treescope: the tree is not a directory")
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if rel != "." && !mayHold(rel, source) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !InScope(rel, source) {
			return nil
		}
		meta, err := entry.Info()
		if err != nil {
			return err
		}
		return visit(rel, path, meta)
	})
}

// mayHold reports whether the directory dir could hold a file in scope: it is inside a scope directory, or on the way to
// the declared source.
func mayHold(dir, source string) bool {
	if InScope(dir+"/x", source) {
		return true
	}
	return strings.HasPrefix(source, dir+"/")
}
