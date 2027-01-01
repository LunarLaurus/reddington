// Package gate decides whether one candidate source file reproduces one function of a MIPS program: a PlayStation 2
// executable or a Nintendo 64 ROM.
//
// It compiles the source with a pinned compiler into an ELF object, cuts the function out by its symbol, applies the
// relocations it can resolve from the project's symbols, and compares every word with the target's bytes over the whole
// declared size. A call to the wrong function is a mismatch. A field it cannot resolve is counted as masked.
package gate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// getwd reports the current directory. Tests replace it to stand in for the different answers os.Getwd gives when $PWD is
// set, unset or stale.
var getwd = os.Getwd

// evalSymlinks follows every symbolic link of a path. Tests replace it with a table of links, since not every platform
// can make a real one.
var evalSymlinks = filepath.EvalSymlinks

// absPath makes p absolute against the working directory getwd reports.
func absPath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	wd, err := getwd()
	if err != nil {
		return "", err
	}
	return filepath.Join(wd, p), nil
}

// resolveAbs returns the absolute path of p with every symbolic link followed.
func resolveAbs(p string) (string, error) {
	// Make the path absolute first: EvalSymlinks leaves "." alone, and Getwd may report a link as the working directory.
	abs, err := absPath(p)
	if err != nil {
		return "", err
	}
	return evalSymlinks(abs)
}

// within reports whether path lies at or below root. Both must be absolute and clean.
func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// checkInsideTree refuses a source path that, after following symbolic links, leaves the current directory.
func checkInsideTree(source string) error {
	root, err := resolveAbs(".")
	if err != nil {
		return fmt.Errorf("resolve the scratch tree: %w", err)
	}
	target, err := resolveAbs(source)
	if err != nil {
		return fmt.Errorf("resolve source: %w", err)
	}
	if !within(root, target) {
		return fmt.Errorf("source %q resolves outside the scratch tree", source)
	}
	return nil
}

// RequireOutsideTree fails when file lies in the current directory (the scratch tree a patch is written into). A file is in
// the tree when the place it ends up after following links is in the tree, or when any directory on the way to it, taken
// as written, resolves into the tree: a path through a link in the tree is one the patch can repoint, and a path outside
// that links in reads patch-controlled bytes. The answer does not depend on how the working directory is spelled (which
// follows $PWD): every spelling of the tree resolves to the same resolved root. The verifier uses it so the function list
// and symbol map cannot come from the patched tree.
func RequireOutsideTree(file string) error {
	root, err := resolveAbs(".")
	if err != nil {
		return fmt.Errorf("resolve the scratch tree: %w", err)
	}
	written, err := absPath(file)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", file, err)
	}
	if _, err := resolveAbs(file); err != nil { // the file must exist
		return fmt.Errorf("resolve %s: %w", file, err)
	}
	if passesThroughTree(root, written) {
		return fmt.Errorf("%s is inside the scratch tree, where a patch can change it; pass a path outside the tree", file)
	}
	return nil
}

// passesThroughTree reports whether the path, or any directory above it, resolves into the tree rooted at root.
func passesThroughTree(root, written string) bool {
	for p := written; ; p = filepath.Dir(p) {
		if resolved, err := evalSymlinks(p); err == nil && within(root, resolved) {
			return true
		}
		if filepath.Dir(p) == p {
			return false
		}
	}
}
