package scaffold

// Migrate moves a repository that keeps its files at the root into the folders of versions, with a file for the record's
// program and for each [[program]]. They are one version, "base", unless the record or a [[program]] says release = "NAME".
// It checks everything first and names what it cannot place and what to do about it; a move that fails part way is
// undone. It leaves the changes uncommitted, for a person to read.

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

// baseVersion is the name of the version of a program that names no release; its owner may rename it.
const baseVersion = "base"

// Move is one file or folder that Migrate moved, both below the repository's top.
type Move struct{ From, To string }

// recordKeys are the keys of a record that Migrate knows how to keep; another key would be lost when the record is
// written again.
var recordKeys = []string{"id", "title", "publisher", "build", "rights", "owner", "prefix", "flags", "compiler", "exe", "code_end",
	"library_end", "main_line", "shared_include", "sha256", "runtime_label", "extra_checks", "basis", "program", "target_title",
	"release"}

// programKeys are the keys of a [[program]] that Migrate knows how to keep.
var programKeys = []string{"title", "exe", "prefix", "compiler", "flags", "code_end", "release"}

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
	Release  string `toml:"release"`
}

// program is one program of the old layout.
type program struct {
	file layout.File
	// release is the version it moves into, and named is true when the record says so.
	release string
	named   bool
}

// home is the folder the program's files are in before the move, "" for the record's own at the top.
func (p program) home(own bool) string {
	if own {
		return ""
	}
	return "programs/" + p.file.Prefix + "/"
}

// folder is where the program's files go.
func (p program) folder() string { return path.Join("targets", p.release, p.file.Prefix) }

// migration is what Migrate is going to do.
type migration struct {
	dir     string
	record  layout.Record
	moves   []Move
	rewrite map[string][]func(string) string // by the path after the move
	// create are the files that are new, with their text; a module file split between releases.
	create map[string]string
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
		return nil, fmt.Errorf("migrate: there is no %s; write the record first%s", RecordFile, alsoUnplaced(unplacedTop(dir, nil)))
	}
	if err != nil {
		return nil, err
	}
	var old layout.Record
	var more struct {
		Program []recordProgram `toml:"program"`
		// TargetTitle names the record's own program on the page, and Release the version it is of.
		TargetTitle string `toml:"target_title"`
		Release     string `toml:"release"`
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
	m := &migration{dir: dir, rewrite: map[string][]func(string) string{}, create: map[string]string{}}
	var bad []string
	for k := range keys {
		if !slices.Contains(recordKeys, k) {
			bad = append(bad, "the record's key "+k+" would be lost: remove it, and add it again after the move")
		}
	}
	if list, ok := keys["program"].([]any); ok {
		for _, e := range list {
			table, _ := e.(map[string]any)
			for k := range table {
				if !slices.Contains(programKeys, k) {
					bad = append(bad, "the [[program]] key "+k+" would be lost: remove it, and add it again after the move")
				}
			}
		}
	}
	if old.Prefix == "" || old.Exe == "" || len(old.SHA256) == 0 {
		return nil, fmt.Errorf("migrate: %s needs prefix, exe and sha256", RecordFile)
	}
	if len(old.SHA256) < 1+len(more.Program) {
		bad = append(bad, "a [[program]] with no hash in sha256: add the hash of its program file to sha256, in the order of "+
			"the programs")
	}

	own := more.TargetTitle
	if own == "" {
		own = path.Base(old.Exe)
	}
	release := more.Release
	if release == "" {
		release = baseVersion
	}
	programs := []program{{release: release, named: more.Release != "", file: layout.File{Prefix: old.Prefix, Title: own,
		Exe: old.Exe, Compiler: old.Compiler, Flags: old.Flags, CodeEnd: old.CodeEnd, LibraryEnd: old.LibraryEnd,
		MainLine: old.MainLine, SHA256: old.SHA256[0], OldSrc: "src"}}}
	for i, p := range more.Program {
		if i+1 >= len(old.SHA256) {
			break
		}
		name := p.Title
		if name == "" {
			name = path.Base(p.Exe)
		}
		of := p.Release
		if of == "" {
			of = release
		}
		programs = append(programs, program{release: of, named: p.Release != "", file: layout.File{Prefix: p.Prefix, Title: name,
			Exe: p.Exe, Compiler: p.Compiler, Flags: p.Flags, CodeEnd: p.CodeEnd, SHA256: old.SHA256[i+1],
			OldSrc: "programs/" + p.Prefix + "/src"}})
	}
	for _, p := range programs {
		if msg := layout.NameProblem(p.release); msg != "" {
			bad = append(bad, "release "+msg)
		}
	}
	bad = append(bad, mergedReleases(programs)...)
	bad = append(bad, m.hashes(programs, old.SHA256)...)
	bad = append(bad, unplacedTop(dir, programs)...)
	bad = append(bad, m.planModules(programs)...)
	bad = append(bad, m.planMoves(programs)...)
	origBad, err := m.planOriginals(programs)
	if err != nil {
		return nil, err
	}
	bad = append(bad, origBad...)
	if len(bad) > 0 {
		slices.Sort(bad)
		return nil, fmt.Errorf("migrate: nothing was moved; see to these first, commit, and run it again: %s",
			strings.Join(slices.Compact(bad), "; "))
	}

	r := old
	r.Prefix, r.Exe, r.Compiler, r.Flags, r.CodeEnd, r.LibraryEnd, r.MainLine = "", "", "", "", "", "", ""
	if st, err := os.Stat(filepath.Join(dir, layout.SharedInclude)); err == nil && st.IsDir() {
		r.SharedInclude = layout.SharedInclude
	}
	r.Versions = nil
	for _, name := range releases(programs) {
		v := layout.Version{Name: name, Title: name}
		if name == programs[0].release {
			switch {
			case old.Build != "":
				v.Title = old.Build
			case name == baseVersion:
				v.Title = "Base"
			}
		}
		for _, p := range programs {
			if p.release == name {
				v.Files = append(v.Files, p.file)
			}
		}
		r.Versions = append(r.Versions, v)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	m.record = r
	return m, nil
}

// releases are the names of the programs' versions, the record's own first.
func releases(programs []program) []string {
	var out []string
	for _, p := range programs {
		if !slices.Contains(out, p.release) {
			out = append(out, p.release)
		}
	}
	return out
}

// mergedReleases names the programs of one file name that would land in one version without the record saying that they
// are of one release.
func mergedReleases(programs []program) []string {
	var bad []string
	for i, a := range programs {
		for _, b := range programs[i+1:] {
			if a.release != b.release || !strings.EqualFold(path.Base(a.file.Exe), path.Base(b.file.Exe)) {
				continue
			}
			if a.named && b.named && !strings.EqualFold(a.file.Exe, b.file.Exe) {
				continue
			}
			bad = append(bad, fmt.Sprintf("%s and %s are both %s and would be one version: if they are of two releases, add "+
				"release = \"NAME\" to the [[program]] of the other one; if not, give both a release and their own exe paths",
				a.file.Prefix, b.file.Prefix, path.Base(a.file.Exe)))
		}
	}
	return bad
}

// hashes gives each program the hash of its program file where orig holds it. The scaffold wrote the hashes in the order
// of the programs, so without the files the order is trusted only when there is one hash for each program.
func (m *migration) hashes(programs []program, listed []string) []string {
	var bad, unread []string
	for i, p := range programs {
		// A file whose path or name two programs have does not say which of them it is.
		alone := func(same func(o program) bool) bool {
			return !slices.ContainsFunc(programs, func(o program) bool { return o.file.Prefix != p.file.Prefix && same(o) })
		}
		var names []string
		if alone(func(o program) bool { return strings.EqualFold(o.file.Exe, p.file.Exe) }) {
			names = append(names, path.Join("orig", p.file.Exe))
		}
		if alone(func(o program) bool { return strings.EqualFold(path.Base(o.file.Exe), path.Base(p.file.Exe)) }) {
			names = append(names, path.Join("orig", path.Base(p.file.Exe)))
		}
		var hash string
		name := path.Join("orig", p.file.Exe)
		for _, name = range names {
			var err error
			if hash, err = fileHash(filepath.Join(m.dir, filepath.FromSlash(name))); err == nil {
				break
			}
			if !errors.Is(err, fs.ErrNotExist) {
				bad = append(bad, name+" cannot be read: "+err.Error())
			}
		}
		switch {
		case hash == "":
			unread = append(unread, name)
		case !slices.ContainsFunc(listed, func(h string) bool { return strings.EqualFold(h, hash) }):
			bad = append(bad, name+", whose hash is not in sha256: add it, or put the file the record means there")
		default:
			programs[i].file.SHA256 = hash
		}
	}
	if len(unread) > 0 && len(listed) != len(programs) {
		bad = append(bad, fmt.Sprintf("%s: sha256 holds %d hashes for %d programs, so put each program file there to say which "+
			"hash is its own", strings.Join(unread, ", "), len(listed), len(programs)))
	}
	for i, a := range programs {
		for _, b := range programs[i+1:] {
			if strings.EqualFold(a.file.SHA256, b.file.SHA256) {
				bad = append(bad, fmt.Sprintf("%s and %s have one hash: list a file that two releases share once, and add its "+
					"[[shared]] entry by hand after the move", a.file.Prefix, b.file.Prefix))
			}
		}
	}
	return bad
}

// planOriginals moves what orig holds and git does not track, the program files and their symbols, to the version each is
// of. A committed file there, such as orig/README.md, stays.
func (m *migration) planOriginals(programs []program) ([]string, error) {
	out, err := exec.Command("git", "-C", m.dir, "ls-files", "-z", "orig").Output() //nolint:gosec // G204: the repository to move
	if err != nil {
		return nil, fmt.Errorf("migrate: list the committed files of orig: %w", err)
	}
	tracked := strings.Split(string(out), "\x00")
	names := releases(programs)
	var bad []string
	err = filepath.WalkDir(filepath.Join(m.dir, "orig"), func(at string, e fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(filepath.Join(m.dir, "orig"), at)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		top, _, below := strings.Cut(rel, "/")
		if slices.Contains(tracked, "orig/"+rel) || (below && slices.Contains(names, top)) {
			return nil
		}
		release := names[0]
		if len(names) > 1 {
			hash, err := fileHash(at)
			if err != nil {
				return err
			}
			if release = originalOf(programs, rel, hash); release == "" {
				bad = append(bad, fmt.Sprintf("orig/%s, whose release nothing says: move it into the orig folder of its release "+
					"(%s)", rel, strings.Join(names, ", ")))
				return nil
			}
		}
		m.moves = append(m.moves, Move{"orig/" + rel, path.Join("orig", release, rel)})
		return nil
	})
	return bad, err
}

// originalOf is the release of a file of orig: that of the program it is, by hash, path, file name or name without its
// ending, and nothing when that does not say one.
func originalOf(programs []program, rel, hash string) string {
	stem := func(name string) string { return strings.TrimSuffix(path.Base(name), path.Ext(name)) }
	for _, same := range []func(p program) bool{
		func(p program) bool { return strings.EqualFold(p.file.SHA256, hash) },
		func(p program) bool { return strings.EqualFold(p.file.Exe, rel) },
		func(p program) bool { return strings.EqualFold(path.Base(p.file.Exe), path.Base(rel)) },
		func(p program) bool { return strings.EqualFold(stem(p.file.Exe), stem(rel)) },
	} {
		var found []program
		for _, p := range programs {
			if same(p) {
				found = append(found, p)
			}
		}
		if of := releases(found); len(of) == 1 {
			return of[0]
		} else if len(of) > 1 {
			return ""
		}
	}
	return ""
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

// unplacedTop are the files at the root that no rule places, each with what to do.
func unplacedTop(dir string, programs []program) []string {
	var out []string
	for _, c := range []struct{ pattern, do string }{
		{"ghidra_functions_*.txt", "move it to programs/PREFIX/ghidra_functions.txt of its program"},
		{".reddington/functions_*.toml", "move it to programs/PREFIX/.reddington/functions.toml of its program"},
		{".reddington/symbols?*.toml", "move it to programs/PREFIX/symbols.toml of its program"},
		{"symbols?*.toml", "move it to programs/PREFIX/symbols.toml of its program"},
		{"symbols/*.toml", "move it to programs/PREFIX/symbols.toml of its program"},
	} {
		found, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(c.pattern)))
		for _, f := range found {
			rel, err := filepath.Rel(dir, f)
			if err != nil {
				continue
			}
			rel = filepath.ToSlash(rel)
			if slices.ContainsFunc(programs, func(p program) bool {
				return slices.Contains(symbolNames(p.file.Prefix), rel)
			}) {
				continue
			}
			out = append(out, rel+": "+c.do)
		}
	}
	return out
}

// symbolNames are the names a program's symbol file has at the top of .reddington.
func symbolNames(prefix string) []string {
	return []string{".reddington/symbols_" + prefix + ".toml", ".reddington/symbols-" + prefix + ".toml",
		".reddington/symbols." + prefix + ".toml"}
}

// planMoves lists the moves and the rewrites of the paths inside the moved files, and names what a program's folder holds
// besides what moves.
func (m *migration) planMoves(programs []program) []string {
	var bad []string
	exists := func(rel string) bool {
		_, err := os.Lstat(filepath.Join(m.dir, filepath.FromSlash(rel)))
		return err == nil
	}
	taken := map[string]string{} // by the path after the move
	move := func(from, to string) bool {
		if !exists(from) {
			return false
		}
		if other, ok := taken[to]; ok {
			bad = append(bad, other+" and "+from+" are both "+path.Base(to)+" of one program: keep one")
			return false
		}
		if exists(to) {
			bad = append(bad, to+" is already there: move it out of the way")
		}
		taken[to] = from
		m.moves = append(m.moves, Move{from, to})
		return true
	}
	// The claims, the config folder and link.order are of one program.
	own := func(home, to string) {
		for _, name := range []string{"claims", "config", "link.order"} {
			move(home+name, path.Join(to, name))
		}
		// A claim names the file it is for, from the repository's top.
		claims, _ := filepath.Glob(filepath.Join(m.dir, filepath.FromSlash(home), "claims", "0x*.txt"))
		for _, c := range claims {
			name := path.Join(to, "claims", filepath.Base(c))
			m.rewrite[name] = append(m.rewrite[name], claimSource(home, to))
		}
	}
	for i, p := range programs {
		to, home := p.folder(), p.home(i == 0)
		if i > 0 {
			accepted := slices.Concat([]string{"src", "tables", "ghidra_functions.txt", ".reddington", "claims", "config",
				"link.order"}, programLists)
			entries, _ := os.ReadDir(filepath.Join(m.dir, filepath.FromSlash(home)))
			for _, e := range entries {
				if !slices.Contains(accepted, e.Name()) {
					bad = append(bad, home+e.Name()+": move sources into "+home+"src/ and tables into "+home+"tables/, and "+
						"anything else out of "+strings.TrimSuffix(home, "/"))
				}
			}
			lists, _ := os.ReadDir(filepath.Join(m.dir, filepath.FromSlash(home), ".reddington"))
			for _, e := range lists {
				if !slices.Contains(programLists, e.Name()) {
					bad = append(bad, home+".reddington/"+e.Name()+": move it out of "+strings.TrimSuffix(home, "/"))
				}
			}
			own(home, to)
		}
		for _, name := range []string{"src", "tables", "ghidra_functions.txt"} {
			move(home+name, path.Join(to, name))
		}
		for _, name := range programLists {
			list := path.Join(to, name)
			from := []string{home + ".reddington/" + name, home + name}
			if name == "symbols.toml" {
				from = append(from, symbolNames(p.file.Prefix)...)
			}
			for _, at := range from {
				if !move(at, list) {
					continue
				}
				if i > 0 {
					m.rewrite[list] = append(m.rewrite[list], quoted(home, to+"/"))
				}
				m.rewrite[list] = append(m.rewrite[list], rootPaths(to))
			}
		}
	}
	if len(programs) == 1 {
		own("", programs[0].folder())
		return bad
	}
	for _, name := range []string{"claims", "config", "link.order"} {
		if exists(name) {
			bad = append(bad, name+": move it into programs/PREFIX/ of its program; if it is "+programs[0].file.Prefix+
				"'s own, take it out of the repository and put it into "+programs[0].folder()+"/ after the move")
		}
	}
	return bad
}

// claimSource rewrites the source path a claim names, from below home to below the program's folder.
func claimSource(home, to string) func(string) string {
	start := regexp.MustCompile(`(?m)^(file:[ \t]*)` + regexp.QuoteMeta(home) + `src/`)
	return func(text string) string { return start.ReplaceAllString(text, "${1}"+to+"/src/") }
}

// quoted rewrites a quoted path that starts with from.
func quoted(from, to string) func(string) string {
	return func(text string) string {
		return strings.ReplaceAll(strings.ReplaceAll(text, `"`+from, `"`+to), `'`+from, `'`+to)
	}
}

var rootPath = regexp.MustCompile(`(["'])((?:src|tables)(?:/|["']))`)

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
	var created []string
	rewritten := map[string][]byte{}
	defer func() {
		if err == nil {
			return
		}
		for name, data := range rewritten {
			err = errors.Join(err, os.WriteFile(at(name), data, 0o644)) //nolint:gosec // G306: put back as it was
		}
		for _, name := range created {
			err = errors.Join(err, os.Remove(at(name)))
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
	for name, text := range m.create {
		if err := os.MkdirAll(filepath.Dir(at(name)), 0o755); err != nil { //nolint:gosec // G301: a shared repository
			return err
		}
		if err := os.WriteFile(at(name), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a shared repository
			return err
		}
		created = append(created, name)
	}
	body, err := toml.Marshal(m.record)
	if err != nil {
		return err
	}
	if err := os.WriteFile(at(RecordFile), append([]byte(recordHeader+"\n"), body...), 0o644); err != nil { //nolint:gosec // G306: a shared repository
		return err
	}
	// Folders that the moves emptied; one that holds anything stays.
	files := 0
	for _, v := range m.record.Versions {
		for _, f := range v.Files {
			files++
			_ = os.Remove(at(path.Join("programs", f.Prefix, ".reddington")))
			_ = os.Remove(at(path.Join("programs", f.Prefix)))
		}
	}
	_ = os.Remove(at("programs"))
	if files > 1 {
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
