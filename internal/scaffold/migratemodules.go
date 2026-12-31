package scaffold

// The module file of the old layout says whose code each program is. A repository of several releases has one for each
// version, so its entries are dealt out between them.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// oldModules is the module file of a repository that keeps its files at the top.
const oldModules = ".reddington/modules.toml"

var (
	moduleStart = regexp.MustCompile(`(?m)^[ \t]*\[\[module\]\]`)
	releaseLine = regexp.MustCompile(`(?m)^release[ \t]*=.*\n?`)
	targetLine  = regexp.MustCompile(`(?m)^(target[ \t]*=[ \t]*).*$`)
)

// moduleBlock is one [[module]] as it is written, and the versions it belongs to.
type moduleBlock struct {
	text     string
	releases []string
}

// splitModules is the text before the first [[module]] and each [[module]] after it.
func splitModules(text string) (head string, blocks []string) {
	starts := moduleStart.FindAllStringIndex(text, -1)
	if len(starts) == 0 {
		return text, nil
	}
	for i, s := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		blocks = append(blocks, text[s[0]:end])
	}
	return text[:starts[0][0]], blocks
}

// planModules moves the module file, dealing its entries out between the releases, and names the entries whose program or
// release it cannot tell.
func (m *migration) planModules(programs []program) []string {
	raw, err := os.ReadFile(filepath.Join(m.dir, filepath.FromSlash(oldModules))) //nolint:gosec // G304: the repository to move
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []string{err.Error()}
	}
	names := releases(programs)
	head, texts := splitModules(string(raw))
	var bad []string
	var blocks []moduleBlock
	for _, text := range texts {
		var one struct {
			Module []struct {
				File    string `toml:"file"`
				Kind    string `toml:"kind"`
				Sources string `toml:"sources"`
				Release string `toml:"release"`
			} `toml:"module"`
		}
		if err := toml.Unmarshal([]byte(text), &one); err != nil || len(one.Module) != 1 {
			return []string{fmt.Sprintf("%s: a [[module]] that cannot be read on its own: %v", oldModules, err)}
		}
		mod := one.Module[0]
		var same []program // the programs of the module's file name
		for _, p := range programs {
			if strings.EqualFold(path.Base(p.file.Exe), path.Base(mod.File)) {
				same = append(same, p)
			}
		}
		block := moduleBlock{text: releaseLine.ReplaceAllString(text, "")}
		switch {
		case mod.Sources != "":
			owner := -1
			for i, p := range programs {
				folder := p.home(i == 0) + "src/"
				if strings.HasPrefix(mod.Sources, folder) && slices.ContainsFunc(same, func(s program) bool {
					return s.file.Prefix == p.file.Prefix
				}) {
					owner = i
				}
			}
			if owner < 0 {
				bad = append(bad, fmt.Sprintf("the sources of %s (%s), which are not in the folder of a program of that name: give "+
					"it a [[program]], move them to programs/PREFIX/src/ and change the paths in its lists and here", mod.File,
					mod.Sources))
				continue
			}
			block.releases = []string{programs[owner].release}
		case mod.Release != "":
			if !slices.Contains(names, mod.Release) {
				bad = append(bad, fmt.Sprintf("the [[module]] %s says release %q, which no program does", mod.File, mod.Release))
			}
			block.releases = []string{mod.Release}
		case len(releases(same)) == 1:
			block.releases = releases(same)
		case len(names) == 1:
			block.releases = names
		case len(same) == 0 && mod.Kind != "binary" && mod.Kind != "game":
			// A library or a system file that no program is: every release lists it.
			block.releases = names
		default:
			bad = append(bad, fmt.Sprintf("the [[module]] %s: add release = \"NAME\" to say which release it is of (%s)", mod.File,
				strings.Join(names, ", ")))
		}
		blocks = append(blocks, block)
	}
	if len(names) == 0 {
		return bad
	}
	// The module file of each version is moved or written there, so nothing may be in its place.
	for _, name := range names {
		to := path.Join("targets", name, "modules.toml")
		if _, err := os.Lstat(filepath.Join(m.dir, filepath.FromSlash(to))); err == nil {
			bad = append(bad, to+" is already there: move it out of the way")
		}
	}
	m.moves = append(m.moves, Move{oldModules, path.Join("targets", names[0], "modules.toml")})
	for _, name := range names {
		to := path.Join("targets", name, "modules.toml")
		var edits []func(string) string
		for i, p := range programs {
			if i > 0 && p.release == name {
				edits = append(edits, quoted(p.home(false), p.folder()+"/"))
			}
		}
		if name == programs[0].release {
			edits = append(edits, rootPaths(programs[0].folder()))
		}
		if len(names) == 1 {
			m.rewrite[to] = edits
			continue
		}
		var body strings.Builder
		first := programs[slices.IndexFunc(programs, func(p program) bool { return p.release == name })]
		body.WriteString(targetLine.ReplaceAllString(head, "${1}'"+path.Base(first.file.Exe)+"'"))
		for _, b := range blocks {
			if slices.Contains(b.releases, name) {
				body.WriteString(strings.TrimRight(b.text, "\r\n") + "\n\n")
			}
		}
		text := strings.TrimRight(body.String(), "\n") + "\n"
		for _, edit := range edits {
			text = edit(text)
		}
		if name == names[0] {
			m.rewrite[to] = []func(string) string{func(string) string { return text }}
		} else {
			m.create[to] = text
		}
	}
	return bad
}
