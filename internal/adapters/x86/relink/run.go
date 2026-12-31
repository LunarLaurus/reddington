package relink

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/tools/headers"
)

// Toolset is the compiler and linker, however they are started.
type Toolset struct {
	// Compile compiles one source, named from the project's folder.
	Compile func(ctx context.Context, source string) (*object.Object, error)
	// Lint returns the first place where a source or a header it includes breaks the rules for the text, or "".
	Lint func(source string) (string, error)
	// Link runs the linker in dir with the response file link.rsp; libDir is the compiler's LIB folder as the linker is
	// to read it. It returns what the linker printed.
	Link func(ctx context.Context, dir string) (string, error)
	// LibDir is the compiler's LIB folder as this program reads it, and LinkerLibDir as the linker does.
	LibDir, LinkerLibDir string
}

// Options say what to link.
type Options struct {
	// Root is the project's folder, absolute; every other path is below it unless absolute.
	Root   string
	Config Config
	// Target is the original program.
	Target []byte
	// Sources are the files to take part, relative to Root.
	Sources []string
	// Named is true when the person named the files: a claimed name another file defines is then not known.
	Named bool
	// OnlySource checks the sources without linking; None links the original alone.
	OnlySource, None bool
	// WithLibrary takes the run-time library from the compiler's own files.
	WithLibrary bool
	// Out is the folder of the objects, the map and the new program.
	Out string
	// ConfigDir holds link_names.txt and library_names.txt; Tables holds code_other.csv. Both relative to Root.
	ConfigDir, Tables string
	// Jobs is how many files compile at a time.
	Jobs int
}

// Result is what a run found. Lines[0] is the verdict: IDENTICAL, SOURCE-OK or DIFF.
type Result struct {
	OK    bool
	Lines []string
}

// Run compiles the sources, places their functions, links and compares. An error is a setup problem: nothing was judged.
func Run(ctx context.Context, o Options, tools Toolset) (Result, error) {
	start := time.Now()
	c := o.Config
	if o.WithLibrary {
		if c.Library == nil {
			return Result{}, errors.New("relink.toml has no [library] table, which --from-library needs")
		}
		areas := map[string]Span{}
		for _, k := range kinds {
			own, ok := c.Library.Own[k.name]
			if !ok {
				return Result{}, fmt.Errorf("relink.toml: library.own.%s is missing", k.name)
			}
			areas[k.name] = own
		}
		c.Areas = areas
	}
	t, err := NewTarget(o.Target, c)
	if err != nil {
		return Result{}, err
	}
	at := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(o.Root, filepath.FromSlash(p))
	}
	given := map[string]uint32{}
	library, err := namesFile(at(o.ConfigDir), "library_names.txt")
	if err != nil {
		return Result{}, err
	}
	linked, err := namesFile(at(o.ConfigDir), "link_names.txt")
	if err != nil {
		return Result{}, err
	}
	for _, m := range []map[string]uint32{library, linked} {
		for n, a := range m {
			given[n] = a
		}
	}
	if !o.WithLibrary {
		library = nil
	}

	var sources []*source
	idle := 0
	for _, name := range o.Sources {
		raw, err := os.ReadFile(at(name)) //nolint:gosec // G304: the project's own sources
		if err != nil {
			return Result{}, err
		}
		s := &source{name: filepath.ToSlash(name), file: filepath.Base(name), claims: claims(string(raw))}
		if len(s.claims) == 0 {
			idle++
			continue
		}
		sources = append(sources, s)
	}

	faults := make([]error, len(sources))
	fatal := make([]error, len(sources))
	slots := make(chan struct{}, max(1, o.Jobs))
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if tools.Lint != nil {
				bad, err := tools.Lint(s.name)
				if err != nil {
					fatal[i] = err
					return
				}
				if bad != "" {
					faults[i] = refuse("%s", bad)
					return
				}
			}
			obj, err := tools.Compile(ctx, s.name)
			if err != nil {
				faults[i] = refuse("%s does not compile: %s", s.name, firstError(err.Error()))
				return
			}
			faults[i] = s.read(obj)
		}()
	}
	wg.Wait()
	if err := errors.Join(fatal...); err != nil {
		return Result{}, err
	}

	var good []*source
	var refused []string
	for i, s := range sources {
		err := faults[i]
		if err == nil {
			err = s.place(t, c)
		}
		var r refusal
		switch {
		case errors.As(err, &r):
			refused = append(refused, r.text)
		case err != nil:
			return Result{}, err
		default:
			good = append(good, s)
		}
	}
	if o.Named && len(good) == 0 && len(refused) == 0 {
		return Result{}, errors.New(`none of these files has a line "// 0xADDRESS MATCH flags=...": nothing was compared`)
	}
	if !o.None && !o.Named && len(good) == 0 && len(refused) == 0 {
		return Result{}, errors.New("no source has a function marked MATCH: nothing was compared; use --none to test the link alone")
	}

	l, err := newLayout(c, t, good, given, library)
	if err != nil {
		return Result{}, err
	}
	tail, err := summary(o, at, l, good, refused, idle)
	if err != nil {
		return Result{}, err
	}
	if o.OnlySource {
		return onlySource(t, l, good, refused, tail), nil
	}
	linkedFile, count, err := link(ctx, o, at(o.Out), c, l, tools)
	if err != nil {
		return Result{}, err
	}

	var bad []int
	for i := range min(len(linkedFile), len(t.data)) {
		if linkedFile[i] != t.data[i] {
			bad = append(bad, i)
		}
	}
	type key struct {
		section string
		at      uint32
	}
	seen := map[key]bool{}
	var places []string
	for _, i := range bad {
		a, section, p := l.where(i)
		k := key{section: section}
		switch {
		case p != nil && p.src != nil:
			k.at = p.start
		case p != nil:
			k.at = a &^ 0xff
		}
		if !seen[k] {
			seen[k] = true
			places = append(places, l.describe(i))
		}
	}
	same := len(bad) == 0 && len(linkedFile) == len(t.data)
	var head string
	switch {
	case same && len(refused) == 0:
		sum := sha256.Sum256(linkedFile)
		head = fmt.Sprintf("IDENTICAL %d bytes, SHA-256 %s", len(linkedFile), hex.EncodeToString(sum[:]))
	case same:
		head = "DIFF " + refused[0]
		tail = append([]string{"without the files that were left out the exe is IDENTICAL"}, tail...)
	default:
		first := fmt.Sprintf("the size: %d bytes, the original has %d", len(linkedFile), len(t.data))
		if len(places) > 0 {
			first = places[0]
		}
		head = "DIFF " + first
		more := []string{fmt.Sprintf("%d bytes differ, in %d places", len(bad), len(places))}
		for _, p := range places[min(1, len(places)):min(20, len(places))] {
			more = append(more, "ALSO DIFFERS: "+p)
		}
		tail = append(more, tail...)
	}
	set := 0
	if s, err := stamps(linkedFile, c); err == nil {
		for _, x := range s {
			set += len(x.bytes)
		}
	}
	tail = append(tail, fmt.Sprintf("%d objects linked with TLINK32 in %.0f s; %d bytes of time and version set after the link",
		count, time.Since(start).Seconds(), set))
	return result(same && len(refused) == 0, head, tail), nil
}

func result(ok bool, head string, tail []string) Result {
	r := Result{OK: ok, Lines: []string{head}}
	for _, l := range tail {
		r.Lines = append(r.Lines, "  "+l)
	}
	return r
}

var compilerError = regexp.MustCompile(`(?m)^(?:Error|Fatal).*`)

func firstError(text string) string {
	if m := compilerError.FindString(strings.ReplaceAll(text, "\r", "")); m != "" {
		return m
	}
	return text[:min(len(text), 200)]
}

// namesFile reads lines of "0xADDRESS name"; a file that does not exist has none.
func namesFile(dir, name string) (map[string]uint32, error) {
	out := map[string]uint32{}
	raw, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: the project's own file
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for i, line := range headers.Lines(string(raw)) {
		line, _, _ = strings.Cut(line, "#")
		s := strings.Fields(line)
		if len(s) == 0 {
			continue
		}
		var a uint64
		if len(s) >= 2 {
			a, err = strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s[0]), "0x"), 16, 32)
		}
		if len(s) < 2 || err != nil {
			return nil, fmt.Errorf("%s line %d must be: 0xADDRESS name", name, i+1)
		}
		out[s[1]] = uint32(a)
	}
	return out, nil
}

// summary are the lines under the verdict, and build/open_names.txt for the names whose address nothing proves.
func summary(o Options, at func(string) string, l *layout, good []*source, refused []string, idle int) ([]string, error) {
	funcs, code, data, refs := 0, uint32(0), uint32(0), 0
	for _, s := range good {
		funcs += len(s.at)
		for _, p := range s.items {
			for _, r := range p.fix {
				if r.kind != toSelf {
					refs++
				}
			}
		}
	}
	for _, k := range kinds {
		for _, p := range l.pieces[k.name] {
			switch {
			case p.src == nil:
			case k.name == "code":
				code += p.end - p.start
			default:
				data += p.end - p.start
			}
		}
	}
	tail := []string{fmt.Sprintf("from source: %d files, %d functions, %d bytes of code, %d bytes of data; %d calls and "+
		"addresses filled in by name", len(good), funcs, code, data, refs)}
	if idle > 0 {
		tail = append(tail, fmt.Sprintf("%d files have no MATCH line and were not used", idle))
	}
	if len(l.twice) > 0 {
		tail = append(tail, fmt.Sprintf("%d functions are in two files (one copy was linked), first: %s", len(l.twice), l.twice[0]))
	}
	for _, r := range refused {
		tail = append(tail, "LEFT OUT: "+r)
	}
	type use struct {
		file string
		at   uint32
	}
	open := map[string]map[uint32]use{}
	for _, s := range good {
		for _, n := range s.notes {
			if open[n.name] == nil {
				open[n.name] = map[uint32]use{}
			}
			if _, ok := open[n.name][n.address]; !ok {
				open[n.name][n.address] = use{s.name, n.at}
			}
		}
	}
	if len(open) == 0 {
		return tail, nil
	}
	names := make([]string, 0, len(open))
	for n := range open {
		names = append(names, n)
	}
	slices.Sort(names)
	var list strings.Builder
	var two []string
	for _, n := range names {
		addresses := make([]uint32, 0, len(open[n]))
		for a := range open[n] {
			addresses = append(addresses, a)
		}
		slices.Sort(addresses)
		var where []string
		for _, a := range addresses {
			u := open[n][a]
			fmt.Fprintf(&list, "0x%08x %s    # read at 0x%08x, used in %s\n", a, n, u.at, u.file)
			where = append(where, fmt.Sprintf("0x%08x in %s", a, u.file))
		}
		if len(where) > 1 && len(two) < 10 {
			two = append(two, fmt.Sprintf("ONE NAME, TWO ADDRESSES: %s is %s", n, strings.Join(where, " and ")))
		}
	}
	out := at("build/open_names.txt")
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(out, []byte(list.String()), 0o644); err != nil { //nolint:gosec // G306: a list for the person
		return nil, err
	}
	line := fmt.Sprintf("NOT PROVEN: %d names have no known address; the address was read from the exe, so their use proves "+
		"nothing. They are in build/open_names.txt. Do: copy a line to config/link_names.txt when you know from other "+
		"evidence that it is right", len(open))
	if o.Named {
		line += " (a name that another source file defines is known only when you name no files)"
	}
	return append(append(tail, line), two...), nil
}

// onlySource compares what the linker would fill into the source items with the original.
func onlySource(t *Target, l *layout, good []*source, refused, tail []string) Result {
	var wrong []uint32
	for _, s := range good {
		for _, p := range s.items {
			for _, r := range p.fix {
				if r.kind != toName || slices.Contains(t.imports, r.name) {
					continue
				}
				q := p.start + uint32(r.at) //nolint:gosec // G115: inside the piece
				v := t.u32(q)
				if r.relative {
					v += q + 4
				}
				a, ok := l.names[r.name]
				if !ok {
					a, ok = l.addr[r.name]
				}
				if !ok {
					// A second copy of an item is not placed, so no name of it has been looked up yet.
					name, err := l.symbol(p.src, r.name)
					if err != nil {
						wrong = append(wrong, q)
						continue
					}
					if slices.Contains(t.imports, name) {
						continue
					}
					if a, ok = l.names[name]; !ok {
						a = l.addr[name]
					}
				}
				if a+binary.LittleEndian.Uint32(p.data[r.at:])-v != 0 {
					wrong = append(wrong, q)
				}
			}
		}
	}
	head := "SOURCE-OK (no link was made)"
	switch {
	case len(refused) > 0:
		head = "DIFF " + refused[0]
	case len(wrong) > 0:
		head = "DIFF " + l.describeAt(wrong[0])
	}
	var more []string
	for _, w := range wrong[min(1, len(wrong)):min(20, len(wrong))] {
		more = append(more, "ALSO DIFFERS: "+l.describeAt(w))
	}
	return result(len(refused) == 0 && len(wrong) == 0, head, append(more, tail...))
}

// where is the address, the section and the piece of a file offset; the section is "header" outside every section.
func (l *layout) where(offset int) (uint32, string, *piece) {
	for _, s := range l.t.img.Sections {
		if offset >= int(s.RawOffset) && offset < int(s.RawOffset)+int(s.RawSize) {
			a := s.VA + uint32(offset) - s.RawOffset //nolint:gosec // G115: inside the section
			return a, s.Name, l.pieceOf(a)
		}
	}
	return 0, "header", nil
}

func (l *layout) describeAt(a uint32) string {
	for _, s := range l.t.img.Sections {
		if a >= s.VA && a-s.VA < s.RawSize {
			return l.describe(int(s.RawOffset + a - s.VA))
		}
	}
	return fmt.Sprintf("0x%08x", a)
}

func (l *layout) describe(offset int) string {
	a, section, p := l.where(offset)
	switch {
	case section == "header":
		return fmt.Sprintf("file offset 0x%x in the header", offset)
	case p == nil:
		return fmt.Sprintf("0x%08x in %s (made by the linker)", a, section)
	case p.src == nil:
		return fmt.Sprintf("0x%08x in an original piece of %s", a, section)
	}
	label := p.label
	if label == "" {
		label = p.kind
	}
	line := fmt.Sprintf("0x%08x %s (%s)", p.start, label, p.src.name)
	for _, r := range p.fix { // a call or address that leads elsewhere
		x := p.start + uint32(r.at) //nolint:gosec // G115: inside the piece
		if x <= a && a < x+4 {
			v := l.t.u32(x)
			if r.relative {
				v += x + 4
			}
			name := r.name
			if name == "" {
				name = "itself"
			}
			return line + fmt.Sprintf(": it uses %s, the original uses 0x%08x there", name, v)
		}
	}
	return line + fmt.Sprintf(": byte %d of it", a-p.start)
}

// libraryFile is a file of the compiler's LIB folder, whatever the case of its letters.
func libraryFile(dir, name string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), name) {
			return filepath.Join(dir, e.Name()), nil
		}
	}
	return "", fmt.Errorf("%s is not in %s", name, dir)
}

// patched is the library with the project's changes to single modules made in it.
func patched(data []byte, patches []Patch) ([]byte, error) {
	out := slices.Clone(data)
	for _, p := range patches {
		old, err := hex.DecodeString(p.Old)
		if err != nil {
			return nil, fmt.Errorf("relink.toml: library.patch old: %w", err)
		}
		replacement, err := hex.DecodeString(p.New)
		if err != nil || len(replacement) != len(old) || len(old) == 0 {
			return nil, errors.New("relink.toml: library.patch new must be as long as old")
		}
		if len(p.Module) > 255 {
			return nil, errors.New("relink.toml: library.patch module is longer than a library name can be")
		}
		module := append([]byte{byte(len(p.Module))}, p.Module...) //nolint:gosec // G115: checked above
		k := strings.Index(string(out), string(module))
		at := -1
		if k >= 0 {
			if i := strings.Index(string(out[k:]), string(old)); i > 0 && i < 0x800 {
				at = k + i
			}
		}
		if at < 0 {
			return nil, fmt.Errorf("the library is not the one relink.toml means: its module %s looks different", p.Module)
		}
		copy(out[at:], replacement)
	}
	return out, nil
}

// link writes the objects in a folder of its own, so that two runs do not disturb each other, runs the linker and sets the
// bytes no link can give. That folder then takes the place of the last one, also when the linker fails, so that its log can
// be read; a run that stops before the linker leaves the last one as it is.
func link(ctx context.Context, o Options, final string, c Config, l *layout, tools Toolset) ([]byte, int, error) {
	if st, err := os.Stat(final); err == nil && !st.IsDir() {
		return nil, 0, fmt.Errorf("%s is a file: give an empty or new folder with --out", final)
	}
	if entries, err := os.ReadDir(final); err == nil && len(entries) > 0 {
		if _, err := os.Stat(filepath.Join(final, "link.rsp")); err != nil {
			return nil, 0, fmt.Errorf("the folder %s holds other files: give an empty or new folder with --out", final)
		}
	}
	if err := os.MkdirAll(filepath.Dir(final), 0o750); err != nil {
		return nil, 0, err
	}
	dir, err := os.MkdirTemp(filepath.Dir(final), "relink-")
	if err != nil {
		return nil, 0, err
	}
	// Only a folder with link.rsp is known as this command's own, so no other folder may take the last one's place.
	listed := false
	defer func() {
		if listed {
			_ = os.RemoveAll(final)
			if os.Rename(dir, final) == nil {
				return
			}
		}
		_ = os.RemoveAll(dir)
	}()
	write := func(name string, data []byte) error {
		return os.WriteFile(filepath.Join(dir, name), data, 0o644) //nolint:gosec // G306: build output
	}
	objects := l.objects(o.WithLibrary)
	var files []string
	for _, f := range objects {
		if err := write(f.name, f.data); err != nil {
			return nil, 0, err
		}
		files = append(files, f.name)
	}
	res, err := l.t.resources()
	if err != nil {
		return nil, 0, err
	}
	stem := strings.TrimSuffix(c.Image, filepath.Ext(c.Image))
	if err := errors.Join(write(stem+".res", resFile(res)), write(stem+".def", []byte(c.Def+"\r\n"))); err != nil {
		return nil, 0, err
	}
	libs := "import32.lib"
	if o.WithLibrary {
		startup, err := libraryFile(tools.LibDir, c.Library.Startup)
		if err != nil {
			return nil, 0, err
		}
		file, err := libraryFile(tools.LibDir, c.Library.File)
		if err != nil {
			return nil, 0, err
		}
		object, err := os.ReadFile(startup) //nolint:gosec // G304: the compiler's own file
		if err != nil {
			return nil, 0, err
		}
		raw, err := os.ReadFile(file) //nolint:gosec // G304: the compiler's own file
		if err != nil {
			return nil, 0, err
		}
		fixed, err := patched(raw, c.Library.Patch)
		if err != nil {
			return nil, 0, err
		}
		if err := errors.Join(write("c0.obj", object), write("rtl.lib", fixed)); err != nil {
			return nil, 0, err
		}
		files = append([]string{"c0.obj"}, files...)
		libs = "import32.lib rtl.lib"
	}
	var lines []string
	for chunk := range slices.Chunk(files, 6) {
		lines = append(lines, strings.Join(chunk, " "))
	}
	rsp := fmt.Sprintf("/Tpe /aa /c /m /s /Gm -L%s +\r\n%s,%s,%s.map,%s,%s.def,%s.res\r\n", tools.LinkerLibDir,
		strings.Join(lines, "+\r\n"), c.Image, stem, libs, stem, stem)
	if err := write("link.rsp", []byte(rsp)); err != nil {
		return nil, 0, err
	}
	listed = true
	var log string
	for range 3 { // Wine under load sometimes fails to load the linker's own library
		log, err = tools.Link(ctx, dir)
		if !strings.Contains(log, "Couldn't load dll") {
			break
		}
	}
	if werr := write("link.log", []byte(log)); werr != nil {
		return nil, 0, werr
	}
	built := filepath.Join(dir, c.Image)
	d, rerr := os.ReadFile(built) //nolint:gosec // G304: what the linker wrote
	var bad []string
	failed := rerr != nil
	for _, line := range headers.Lines(strings.ReplaceAll(log, "\r", "")) {
		if linkComplaint.MatchString(line) {
			bad = append(bad, line)
			failed = failed || !strings.Contains(strings.ToLower(line), "warning")
		}
	}
	if failed {
		text := strings.Join(bad[:min(5, len(bad))], " | ")
		if text == "" {
			text = log[max(0, len(log)-300):]
		}
		return nil, 0, fmt.Errorf("the link failed (link.log in the output folder has all of it): %s", errors.Join(errors.New(text), err))
	}
	set, err := stamps(d, c)
	if err != nil {
		return nil, 0, err
	}
	for _, s := range set {
		if s.at >= 0 && s.at+len(s.bytes) <= len(d) {
			copy(d[s.at:], s.bytes)
		}
	}
	if err := write(c.Image, d); err != nil {
		return nil, 0, err
	}
	return d, len(files), nil
}

var linkComplaint = regexp.MustCompile(`(?i)error|fatal|unresolved|warning`)
