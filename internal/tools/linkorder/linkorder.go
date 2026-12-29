// Package linkorder writes a project's link.order: its source modules in the order of the first address each claims.
package linkorder

import (
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// preamble names the script this package replaces, so that a project's committed file stays as it is.
const preamble = "## The original's module order: one module per line, in ascending order of the first function address.\n" +
	"## Written by tools/derive_link_order.py from the `// 0xVA STATE` headers in src/. Do not edit by hand.\n"

var header = regexp.MustCompile(`(?m)^//[ \t]*0x([0-9a-fA-F]{8})[ \t]+(?:OPEN|MATCH)\b`)

type module struct {
	name    string
	address uint64
	placed  bool
}

// render builds the file for every .cpp below src and returns it with the number of modules.
func render(src string) (string, int, error) {
	var modules []module
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".cpp" {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: the project's own sources
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		m := module{name: filepath.ToSlash(rel)}
		for _, found := range header.FindAllSubmatch(data, -1) {
			address, err := strconv.ParseUint(string(found[1]), 16, 32)
			if err != nil {
				return err
			}
			if !m.placed || address < m.address {
				m.address, m.placed = address, true
			}
		}
		modules = append(modules, m)
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	// Placed modules first, by address; equal addresses and unplaced modules by path, compared folder by folder.
	slices.SortFunc(modules, func(a, b module) int {
		if a.placed != b.placed {
			if a.placed {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.address, b.address); c != 0 {
			return c
		}
		return slices.Compare(strings.Split(a.name, "/"), strings.Split(b.name, "/"))
	})
	out := strings.Builder{}
	out.WriteString(preamble)
	for _, m := range modules {
		note := "no address"
		if m.placed {
			note = fmt.Sprintf("0x%08x", m.address)
		}
		fmt.Fprintf(&out, "%-56s # %s\n", m.name, note)
	}
	return out.String(), len(modules), nil
}

// Run writes out from the sources below src, or with check compares it. It returns the exit code: 0 written or current,
// 1 out of date, 2 a file cannot be read or written.
func Run(src, out string, check bool, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "link-order: %v\n", err)
		return 2
	}
	text, count, err := render(src)
	if err != nil {
		return fail(err)
	}
	if check {
		current, err := os.ReadFile(out) //nolint:gosec // G304: the file the person named
		if err != nil && !os.IsNotExist(err) {
			return fail(err)
		}
		if strings.ReplaceAll(string(current), "\r\n", "\n") != text {
			_, _ = fmt.Fprintf(stderr, "%s is out of date: run reddington tools link-order\n", filepath.Base(out))
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "%s is current\n", filepath.Base(out))
		return 0
	}
	if err := os.WriteFile(out, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a repository file
		return fail(err)
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s: %d modules\n", filepath.Base(out), count)
	return 0
}
