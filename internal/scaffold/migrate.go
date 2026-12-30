package scaffold

// Migrate moves a repository that keeps its files at the root into the folders of versions: one version, "base", with a
// file for the record's program and for each [[program]]. It checks everything first and names what it cannot place; a
// move that fails part way is undone. It leaves the changes uncommitted, for a person to read.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/layout"
	"reddington/internal/tools/progress"
)

// baseVersion is the name of the version a repository's files move into; its owner may rename it.
const baseVersion = "base"

// Move is one file or folder that Migrate moved, both below the repository's top.
type Move struct{ From, To string }

// recordKeys are the keys of a record that Migrate knows how to keep; another key would be lost when the record is
// written again.
var recordKeys = []string{"id", "title", "publisher", "build", "rights", "owner", "prefix", "flags", "compiler", "exe", "code_end",
	"library_end", "main_line", "shared_include", "sha256", "runtime_label", "extra_checks", "basis", "program", "target_title"}

// programLists are the lists that each program keeps of its own.
var programLists = []string{"functions.toml", "open.toml", "queue.toml", "symbols.toml"}

// recordProgram is a [[program]] of a record from before versions.
type recordProgram struct {
	Title    string `toml:"title"`
	Exe      string `toml:"exe"`
	Prefix   string `toml:"prefix"`
	Compiler string `toml:"compiler"`
	Flags    string `toml:"flags"`
	CodeEnd  string `toml:"code_end"`
}

// migration is what Migrate is going to do.
type migration struct {
	dir     string
	record  layout.Record
	moves   []Move
	rewrite map[string][]func(string) string // by the path after the move
}

// Migrate moves the repository at dir into the version folders, and returns what it moved: nothing when the record already
// has versions. It refuses a tree with uncommitted changes and a layout it cannot place, and changes nothing then.
func Migrate(dir string) ([]Move, error) {
	m, err := planMigration(dir)
	if err != nil || m == nil {
		return nil, err
	}
	if err := m.apply(); err != nil {
		return nil, err
	}
	return m.moves, nil
}

func planMigration(dir string) (*migration, error) {
	out, err := exec.Command("git", "-C", dir, "status", "--porcelain").Output() //nolint:gosec // G204: the repository to move
	if err != nil {
		return nil, fmt.Errorf("migrate: %s is not a git checkout: %w", dir, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(RecordFile))) //nolint:gosec // G304: the repository to move
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("migrate: there is no %s; write the record first%s", RecordFile, alsoUnplaced(unplacedTop(dir)))
	}
	if err != nil {
		return nil, err
	}
	var old layout.Record
	var more struct {
		Program []recordProgram `toml:"program"`
		// TargetTitle names the record's own program on the page.
		TargetTitle string `toml:"target_title"`
	}
	keys := map[string]any{}
	for _, into := range []any{&old, &more, &keys} {
		if err := toml.Unmarshal(raw, into); err != nil {
			return nil, fmt.Errorf("migrate: %s: %w", RecordFile, err)
		}
	}
	if len(old.Versions) > 0 {
		return nil, nil
	}
	if len(strings.TrimSpace(string(out))) > 0 {
		return nil, errors.New("migrate: the tree has uncommitted changes; commit or stash them first, then run it again")
	}
	m := &migration{dir: dir, rewrite: map[string][]func(string) string{}}
	bad := unplacedTop(dir)
	for k := range keys {
		if !slices.Contains(recordKeys, k) {
			bad = append(bad, "the record's key "+k)
		}
	}
	if old.Prefix == "" || old.Exe == "" || len(old.SHA256) == 0 {
		return nil, fmt.Errorf("migrate: %s needs prefix, exe and sha256", RecordFile)
	}
	if len(old.SHA256) < 1+len(more.Program) {
		bad = append(bad, "a [[program]] with no hash in sha256")
	}

	title := old.Build
	if title == "" {
		title = "Base"
	}
	own := more.TargetTitle
	if own == "" {
		own = path.Base(old.Exe)
	}
	files := []layout.File{{Prefix: old.Prefix, Title: own, Exe: old.Exe, Compiler: old.Compiler, Flags: old.Flags,
		CodeEnd: old.CodeEnd, LibraryEnd: old.LibraryEnd, MainLine: old.MainLine, SHA256: old.SHA256[0], OldSrc: "src"}}
	for i, p := range more.Program {
		if i+1 >= len(old.SHA256) {
			break
		}
		name := p.Title
		if name == "" {
			name = path.Base(p.Exe)
		}
		files = append(files, layout.File{Prefix: p.Prefix, Title: name, Exe: p.Exe, Compiler: p.Compiler, Flags: p.Flags,
			CodeEnd: p.CodeEnd, SHA256: old.SHA256[i+1], OldSrc: "programs/" + p.Prefix + "/src"})
	}
	// The scaffold wrote the hashes in the order of the programs, so without the files the order is trusted only when
	// there is one hash for each program. A program file that is here says which hash is its own.
	unread := []string{}
	for i, f := range files {
		name := path.Join("orig", path.Base(f.Exe))
		hash, err := fileHash(filepath.Join(dir, filepath.FromSlash(name)))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			unread = append(unread, name)
		case err != nil:
			return nil, err
		case !slices.ContainsFunc(old.SHA256, func(h string) bool { return strings.EqualFold(h, hash) }):
			bad = append(bad, name+", whose hash is not in sha256")
		default:
			files[i].SHA256 = hash
		}
	}
	if len(unread) > 0 && len(old.SHA256) != len(files) {
		bad = append(bad, fmt.Sprintf("%s: sha256 holds %d hashes for %d programs, so put each program file there to say which "+
			"hash is its own", strings.Join(unread, ", "), len(old.SHA256), len(files)))
	}
	bad = append(bad, m.moduleProblems(files)...)
	bad = append(bad, m.planMoves(files)...)
	// The program files and their symbols are not committed; they go with the version.
	// A committed file there, such as orig/README.md, stays.
	tracked, err := exec.Command("git", "-C", dir, "ls-files", "orig").Output() //nolint:gosec // G204: the repository to move
	if err != nil {
		return nil, fmt.Errorf("migrate: list the committed files of orig: %w", err)
	}
	originals, _ := os.ReadDir(filepath.Join(dir, "orig"))
	for _, e := range originals {
		if e.Type().IsRegular() && !slices.Contains(strings.Fields(string(tracked)), path.Join("orig", e.Name())) {
			m.moves = append(m.moves, Move{path.Join("orig", e.Name()), path.Join("orig", baseVersion, e.Name())})
		}
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return nil, fmt.Errorf("migrate: nothing was moved; place these by hand first: %s", strings.Join(slices.Compact(bad), "; "))
	}

	r := old
	r.Prefix, r.Exe, r.Compiler, r.Flags, r.CodeEnd, r.LibraryEnd, r.MainLine = "", "", "", "", "", "", ""
	if st, err := os.Stat(filepath.Join(dir, layout.SharedInclude)); err == nil && st.IsDir() {
		r.SharedInclude = layout.SharedInclude
	}
	r.Versions = []layout.Version{{Name: baseVersion, Title: title, Files: files}}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	m.record = r
	return m, nil
}

func fileHash(name string) (string, error) {
	f, err := os.Open(name) //nolint:gosec // G304: a program file of the repository to move
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func alsoUnplaced(found []string) string {
	if len(found) == 0 {
		return ""
	}
	return ", and place these by hand: " + strings.Join(found, ", ")
}

// unplacedTop are the files and folders at the root that no rule places.
func unplacedTop(dir string) []string {
	var out []string
	for _, pattern := range []string{"ghidra_functions_*.txt", ".reddington/functions_*.toml"} {
		found, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pattern)))
		for _, f := range found {
			rel, err := filepath.Rel(dir, f)
			if err == nil {
				out = append(out, filepath.ToSlash(rel))
			}
		}
	}
	return out
}

// moduleProblems names the modules whose sources are not those of the one program that owns their folder.
func (m *migration) moduleProblems(files []layout.File) []string {
	modules, err := progress.LoadModules(filepath.Join(m.dir, ".reddington", "modules.toml"))
	if err != nil {
		return []string{err.Error()}
	}
	var bad []string
	for _, mod := range modules.Sources() {
		owner := "src/"
		for _, f := range files[1:] {
			if strings.EqualFold(path.Base(f.Exe), path.Base(mod.File)) {
				owner = "programs/" + f.Prefix + "/"
			}
		}
		rootOwns := strings.EqualFold(path.Base(files[0].Exe), path.Base(mod.File))
		if !strings.HasPrefix(mod.Sources, owner) || (owner == "src/" && !rootOwns) {
			bad = append(bad, fmt.Sprintf("the sources of %s (%s), which has no [[program]] of its own", mod.File, mod.Sources))
		}
	}
	return bad
}

// planMoves lists the moves and the rewrites of the paths inside the moved files, and names what a program's folder holds
// besides what moves.
func (m *migration) planMoves(files []layout.File) []string {
	var bad []string
	exists := func(rel string) bool {
		_, err := os.Lstat(filepath.Join(m.dir, filepath.FromSlash(rel)))
		return err == nil
	}
	move := func(from, to string) bool {
		if !exists(from) {
			return false
		}
		if exists(to) {
			bad = append(bad, to+" is already there")
		}
		m.moves = append(m.moves, Move{from, to})
		return true
	}
	var programPaths []func(string) string
	for i, f := range files {
		to := path.Join("targets", baseVersion, f.Prefix)
		from := "."
		if i > 0 {
			from = path.Join("programs", f.Prefix)
			entries, _ := os.ReadDir(filepath.Join(m.dir, filepath.FromSlash(from)))
			for _, e := range entries {
				if !slices.Contains([]string{"src", "tables", "ghidra_functions.txt", ".reddington"}, e.Name()) {
					bad = append(bad, path.Join(from, e.Name()))
				}
			}
			own, _ := os.ReadDir(filepath.Join(m.dir, filepath.FromSlash(from), ".reddington"))
			for _, e := range own {
				if !slices.Contains(programLists, e.Name()) {
					bad = append(bad, path.Join(from, ".reddington", e.Name()))
				}
			}
			programPaths = append(programPaths, quoted(`programs/`+f.Prefix+`/`, to+"/"))
		}
		for _, name := range []string{"src", "tables", "ghidra_functions.txt"} {
			move(path.Join(from, name), path.Join(to, name))
		}
		for _, name := range programLists {
			list := path.Join(to, name)
			if move(path.Join(from, ".reddington", name), list) {
				if i > 0 {
					m.rewrite[list] = append(m.rewrite[list], quoted(`programs/`+f.Prefix+`/`, to+"/"))
				}
				m.rewrite[list] = append(m.rewrite[list], rootPaths(to))
			}
		}
	}
	// The claims, the config folder and link.order are of one program. With several, a person says whose they are.
	own := path.Join("targets", baseVersion, files[0].Prefix)
	for _, name := range []string{"claims", "config", "link.order"} {
		if len(files) > 1 {
			if exists(name) {
				bad = append(bad, name)
			}
			continue
		}
		move(name, path.Join(own, name))
	}
	// A claim names the file it is for, from the repository's top.
	claims, _ := filepath.Glob(filepath.Join(m.dir, "claims", "0x*.txt"))
	for _, c := range claims {
		if len(files) > 1 {
			break
		}
		name := path.Join(own, "claims", filepath.Base(c))
		m.rewrite[name] = append(m.rewrite[name], func(text string) string {
			return claimFile.ReplaceAllString(text, "${1}"+own+"/src/")
		})
	}
	modules := path.Join("targets", baseVersion, "modules.toml")
	if move(".reddington/modules.toml", modules) {
		m.rewrite[modules] = append(programPaths, rootPaths(path.Join("targets", baseVersion, files[0].Prefix)))
	}
	return bad
}

// quoted rewrites a quoted path that starts with from.
func quoted(from, to string) func(string) string {
	return func(text string) string {
		return strings.ReplaceAll(strings.ReplaceAll(text, `"`+from, `"`+to), `'`+from, `'`+to)
	}
}

var rootPath = regexp.MustCompile(`(["'])((?:src|tables)(?:/|["']))`)

// claimFile finds the start of the source path a claim names.
var claimFile = regexp.MustCompile(`(?m)^(file:[ \t]*)src/`)

// rootPaths rewrites the quoted paths below src and tables to lie below dir.
func rootPaths(dir string) func(string) string {
	return func(text string) string { return rootPath.ReplaceAllString(text, "${1}"+dir+"/${2}") }
}

// apply moves and rewrites, and puts the repository back as it was when a step fails.
func (m *migration) apply() (err error) {
	at := func(rel string) string { return filepath.Join(m.dir, filepath.FromSlash(rel)) }
	saved := map[string][]byte{}
	for _, name := range slices.Concat(Owned, retiredNames(Options{}), []string{RecordFile, WrittenFile, "STATUS.md"}) {
		if data, readErr := os.ReadFile(at(name)); readErr == nil { //nolint:gosec // G304: a file of the repository
			saved[name] = data
		}
	}
	var done []Move
	rewritten := map[string][]byte{}
	defer func() {
		if err == nil {
			return
		}
		for name, data := range rewritten {
			err = errors.Join(err, os.WriteFile(at(name), data, 0o644)) //nolint:gosec // G306: put back as it was
		}
		for _, mv := range slices.Backward(done) {
			// A folder that the moves emptied may be gone.
			err = errors.Join(err, os.MkdirAll(filepath.Dir(at(mv.From)), 0o755), os.Rename(at(mv.To), at(mv.From))) //nolint:gosec // G301
		}
		for name, data := range saved {
			err = errors.Join(err, os.MkdirAll(filepath.Dir(at(name)), 0o755), os.WriteFile(at(name), data, 0o644)) //nolint:gosec // as it was
		}
	}()
	for _, mv := range m.moves {
		if err := os.MkdirAll(filepath.Dir(at(mv.To)), 0o755); err != nil { //nolint:gosec // G301: a shared repository
			return err
		}
		if err := os.Rename(at(mv.From), at(mv.To)); err != nil {
			return err
		}
		done = append(done, mv)
	}
	for name, edits := range m.rewrite {
		data, err := os.ReadFile(at(name)) //nolint:gosec // G304: a file just moved
		if err != nil {
			return err
		}
		text := string(data)
		for _, edit := range edits {
			text = edit(text)
		}
		rewritten[name] = data
		if err := os.WriteFile(at(name), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a shared repository
			return err
		}
	}
	body, err := toml.Marshal(m.record)
	if err != nil {
		return err
	}
	if err := os.WriteFile(at(RecordFile), append([]byte(recordHeader+"\n"), body...), 0o644); err != nil { //nolint:gosec // G306: a shared repository
		return err
	}
	// Folders that the moves emptied; one that holds anything stays.
	for _, f := range m.record.Versions[0].Files[1:] {
		_ = os.Remove(at(path.Join("programs", f.Prefix, ".reddington")))
		_ = os.Remove(at(path.Join("programs", f.Prefix)))
	}
	_ = os.Remove(at("programs"))
	if len(m.record.Versions[0].Files) > 1 {
		if err := m.status(); err != nil {
			return err
		}
	}
	_, err = Refresh(m.dir, false)
	return err
}

var oldCount = regexp.MustCompile(`Matched functions:\s*\d+,\s*[\d,]+\s+bytes of(?: at most)?\s+[\d,]+(?:\s*\([\d.]+ percent\))?`)

// status writes into STATUS.md the count and the table that a repository of several programs is checked against.
func (m *migration) status() error {
	name := filepath.Join(m.dir, "STATUS.md")
	data, err := os.ReadFile(name) //nolint:gosec // G304: the repository's status
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	count, table, err := progress.StatusLines(m.dir)
	if err != nil {
		return err
	}
	text := string(data)
	if oldCount.MatchString(text) {
		text = oldCount.ReplaceAllLiteralString(text, count)
	} else {
		text += "\n" + count + "\n"
	}
	text = strings.TrimRight(text, "\n") + "\n\n" + strings.Join(table, "\n") + "\n"
	return os.WriteFile(name, []byte(text), 0o644) //nolint:gosec // G306: a shared repository
}
