package x86gate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/twins"
)

// retargetLimit is how many distinct candidates one function gets.
const retargetLimit = 3

var commentLine = regexp.MustCompile(`(?m)^//.*\n`)

// retarget writes candidates for targets that have a matched function's skeleton but other offsets or sizes, as the
// instantiations of one template do: the matched source with the addresses renamed and the char arrays resized. A
// function that an exact twin already covers is left to it.
func retarget(root, out string, read twins.Reader, inImage func(uint32) bool, known []twins.Known, targets []twins.Target,
	exact []twins.Proposal) (written, functions int) {
	type shape struct {
		known    twins.Known
		nums     []uint32
		contains func(uint32) bool // the donor's program
	}
	donors := map[string][]shape{}
	for _, k := range known {
		readKnown, contains := read, inImage
		if k.Read != nil {
			readKnown, contains = k.Read, k.Contains
		}
		if code, err := readKnown(k.Address, k.Size); err == nil {
			if key, nums, ok := twins.Skeleton(code, k.Address); ok {
				donors[key] = append(donors[key], shape{k, nums, contains})
			}
		}
	}
	covered := map[uint32]bool{}
	for _, p := range exact {
		covered[p.To] = true
	}
	for _, t := range targets {
		if covered[t.Address] {
			continue
		}
		code, err := read(t.Address, t.Size)
		if err != nil {
			continue
		}
		key, nums, ok := twins.Skeleton(code, t.Address)
		if !ok {
			continue
		}
		seen := map[string]bool{}
		for _, d := range donors[key] {
			if len(seen) == retargetLimit || d.known.Read == nil && d.known.Address == t.Address {
				continue
			}
			pairs, delta, ok := twins.Retarget(d.nums, nums, d.contains, inImage)
			if !ok {
				continue
			}
			path := filepath.FromSlash(d.known.Source)
			if !filepath.IsAbs(path) {
				path = filepath.Join(root, path)
			}
			src, err := os.ReadFile(path) //nolint:gosec // G304: a path from the project's or a donor's list
			if err != nil {
				continue
			}
			text, err := twins.Rewrite(string(src), d.known.Address, t.Address, t.Size, pairs)
			if err != nil {
				continue
			}
			text = twins.Resize(text, delta)
			body := commentLine.ReplaceAllString(text, "")
			if seen[body] {
				continue
			}
			seen[body] = true
			name := candidateName(d.known.Source, t.Address)
			if len(seen) > 1 {
				ext := filepath.Ext(name)
				name = fmt.Sprintf("%s_%d%s", strings.TrimSuffix(name, ext), len(seen), ext)
			}
			if place(filepath.Join(out, name), text) == "written" {
				written++
			}
		}
		if len(seen) > 0 {
			functions++
		}
	}
	return written, functions
}
