// Package queue keeps a project's queue of functions to match: tables/queue.csv, and the claims people and agents commit
// under claims/ so that two of them do not write one file.
//
// The project says where a function is written in .reddington/queue.toml:
//
//	dir = "game"                 # the folder under src/ for a function of no area
//	[[area]]
//	dir = "gadgets"              # functions from `from` up to, not including, `to` are written here
//	from = "0x00440e20"
//	to = "0x0045d354"
package queue

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/tools/headers"
)

// made are the words of functions.csv's detail column for a function the compiler writes; nobody is given one.
var made = []string{"inline or made by the compiler", "static init", "static exit"}

// addressFile is the name of a source file written for one function: any project's prefix and the address.
var addressFile = regexp.MustCompile(`_[0-9a-fA-F]{8}\.[A-Za-z]+$`)

type area struct {
	Dir  string `toml:"dir"`
	From string `toml:"from"`
	To   string `toml:"to"`
}

type config struct {
	Dir  string `toml:"dir"`
	Area []area `toml:"area"`
}

// Row is one line of tables/queue.csv or tables/functions.csv, by column name.
type Row map[string]string

func (r Row) address() uint32 {
	v, _ := strconv.ParseUint(strings.TrimPrefix(r["address"], "0x"), 16, 32)
	return uint32(v) //nolint:gosec // G115: limited to 32 bits above
}

func (r Row) size() int {
	n, _ := strconv.Atoi(r["size"])
	return n
}

func (r Row) madeByCompiler() bool {
	return slices.ContainsFunc(made, func(m string) bool { return strings.Contains(r["detail"], m) })
}

// Claim is one file of claims/.
type Claim struct{ State, Who, Date, File, Note string }

// Places are a queue's files below the root, with forward slashes: the config, the tables' folder, the sources' folder and
// the claims' folder.
type Places struct{ Config, Tables, Src, Claims string }

// Root is where a project without [[version]] entries keeps them.
var Root = Places{Config: ".reddington/queue.toml", Tables: "tables", Src: "src", Claims: "claims"}

type project struct {
	root      string
	places    Places
	config    config
	functions map[uint32]Row
	// order keeps the rows of functions.csv in the file's order.
	order []Row
	// done is each function marked MATCH in src/, with its file.
	done map[uint32]string
	// begun is, for each original file, the file under src/ that already holds functions of it.
	begun  map[string]string
	claims map[uint32]Claim
}

var errSetup = errors.New("setup")

func setupError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errSetup}, args...)...)
}

func readTable(root, dir, name string) ([]Row, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(dir), name)) //nolint:gosec // G304: the project's own table
	if errors.Is(err, fs.ErrNotExist) {
		return nil, setupError("%s/%s is missing", dir, name)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	all, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s/%s: %w", dir, name, err)
	}
	var rows []Row
	for i := 1; i < len(all); i++ {
		row := Row{}
		for j, column := range all[0] {
			row[column] = all[i][j]
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func load(root string, places Places) (*project, error) {
	p := &project{root: root, places: places, functions: map[uint32]Row{}, done: map[uint32]string{}, begun: map[string]string{},
		claims: map[uint32]Claim{}}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(places.Config))) //nolint:gosec // G304: the project's file
	if errors.Is(err, fs.ErrNotExist) {
		return nil, setupError("%s is missing; docs/TOOLS.md shows what it holds", places.Config)
	}
	if err != nil {
		return nil, err
	}
	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p.config); err != nil {
		return nil, setupError("%s: %v", places.Config, err)
	}
	if p.order, err = readTable(root, places.Tables, "functions.csv"); err != nil {
		return nil, err
	}
	for _, r := range p.order {
		p.functions[r.address()] = r
	}
	if err := p.sources(); err != nil {
		return nil, err
	}
	return p, p.readClaims()
}

func (p *project) sources() error {
	entries, err := headers.Scan(filepath.Join(p.root, filepath.FromSlash(p.places.Src)))
	if err != nil {
		return err
	}
	// A file named for one address counts after every other file that holds the same function.
	own := func(path string) bool { return addressFile.MatchString(filepath.Base(path)) }
	slices.SortStableFunc(entries, func(a, b headers.Entry) int {
		switch {
		case own(a.Path) == own(b.Path):
			return 0
		case own(a.Path):
			return -1
		}
		return 1
	})
	for _, e := range entries {
		if e.Header == nil {
			continue
		}
		rel, err := filepath.Rel(p.root, e.Path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if e.Header.State == "MATCH" {
			p.done[e.Header.VA] = rel
		}
		if f, ok := p.functions[e.Header.VA]; ok && !own(e.Path) && p.begun[f["file"]] == "" {
			p.begun[f["file"]] = rel
		}
	}
	return nil
}

func (p *project) readClaims() error {
	paths, err := filepath.Glob(filepath.Join(p.root, filepath.FromSlash(p.places.Claims), "0x*.txt"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		v, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(path), ".txt")[2:], 16, 32)
		if err != nil {
			return setupError("%s/%s is not named for an address", p.places.Claims, filepath.Base(path))
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the project's own file
		if err != nil {
			return err
		}
		fields := map[string]string{}
		for _, line := range headers.Lines(string(raw)) {
			k, value, _ := strings.Cut(line, ":")
			fields[strings.TrimSpace(k)] = strings.TrimSpace(value)
		}
		p.claims[uint32(v)] = Claim{fields["state"], fields["who"], fields["date"], fields["file"], fields["note"]}
	}
	return nil
}

// targetFile is where a function is written.
func (p *project) targetFile(r Row) string {
	if f := p.begun[r["file"]]; f != "" {
		return f
	}
	dir := p.config.Dir
	for _, a := range p.config.Area {
		from, to := Row{"address": a.From}.address(), Row{"address": a.To}.address()
		if at := r.address(); at >= from && at < to {
			dir = a.Dir
			break
		}
	}
	return p.places.Src + "/" + strings.TrimPrefix(dir+"/"+r["file"], "/")
}

// free are the items nobody has, in the queue's order; those in a file that who has claimed come first.
func (p *project) free(queue []Row, who string) []Row {
	taken := map[string]string{}
	for _, address := range sortedKeys(p.claims) {
		if c := p.claims[address]; c.State == "claimed" {
			taken[c.File] = c.Who
		}
	}
	var mine, rest []Row
	for _, r := range queue {
		a := r.address()
		if _, done := p.done[a]; done {
			continue
		}
		if _, claimed := p.claims[a]; claimed {
			continue
		}
		switch owner, has := taken[p.targetFile(r)]; {
		case !has:
			rest = append(rest, r)
		case who != "" && owner == who:
			mine = append(mine, r)
		}
	}
	return append(mine, rest...)
}

func sortedKeys(m map[uint32]Claim) []uint32 {
	keys := make([]uint32, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ofProgram reports whether a row of the function table is the program's own code: kind "program", or "game" in tables
// written before `map`.
func (r Row) ofProgram() bool { return r["kind"] == "program" || r["kind"] == "game" }

// checkQueue returns what is wrong with a queue, none when it is sound.
func checkQueue(queue []Row, functions map[uint32]Row) []string {
	var bad []string
	seen := map[uint32]bool{}
	for _, r := range queue {
		a := r.address()
		if seen[a] {
			bad = append(bad, r["address"]+" is there twice")
		}
		switch f := functions[a]; {
		case f == nil || !f.ofProgram():
			bad = append(bad, r["address"]+" is no function of the program")
		case f.madeByCompiler():
			bad = append(bad, r["address"]+" is written by the compiler")
		case f["size"] != r["size"]:
			bad = append(bad, r["address"]+" has another size in functions.csv")
		}
		seen[a] = true
	}
	if len(queue) == 0 {
		bad = append(bad, "it has no row")
	}
	return bad
}

// commas writes n with a comma before each group of three digits.
func commas(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func (p *project) list(w io.Writer, queue []Row, n int) {
	free := map[uint32]bool{}
	for _, r := range p.free(queue, "") {
		free[r.address()] = true
	}
	var left []Row
	bytes := 0
	for _, r := range queue {
		if _, done := p.done[r.address()]; !done {
			left = append(left, r)
			bytes += r.size()
		}
	}
	_, _ = fmt.Fprintf(w, "OK %d functions, %s bytes to do; %d free\n", len(left), commas(bytes), len(free))
	_, _ = fmt.Fprintf(w, "  %-5s %-3s %-11s %6s  %-26s %-34s %-22s %s\n",
		"order", "grp", "address", "bytes", "file", "name", "most like", "state")
	for _, r := range left[:max(0, min(n, len(left)))] {
		state := ""
		if c, ok := p.claims[r.address()]; ok {
			state = c.State + " by " + c.Who
		} else if !free[r.address()] {
			state = "file is taken"
		}
		like := ""
		if r["like"] != "" {
			like = r["like"] + " " + r["percent"] + "%"
		}
		_, _ = fmt.Fprintf(w, "  %-5s %-3s %-11s %6s  %-26.26s %-34.34s %-22s %s\n",
			r["order"], r["group"], r["address"], r["size"], r["file"], r["name"], like, state)
	}
	var compiler, compilerBytes, mfc, mfcBytes, mfcDone int
	for _, r := range p.order {
		switch {
		case r.ofProgram() && r.madeByCompiler():
			compiler++
			compilerBytes += r.size()
		case r["kind"] == "mfc":
			mfc++
			mfcBytes += r.size()
			if _, done := p.done[r.address()]; done {
				mfcDone++
			}
		}
	}
	_, _ = fmt.Fprintf(w, "  not in this list: %d functions, %s bytes, that are inline or written by the compiler "+
		"(they come with their file)\n", compiler, commas(compilerBytes))
	_, _ = fmt.Fprintf(w, "  and Microsoft's MFC: %d functions, %s bytes, that nobody has to write (docs/MFC.md; %d are in src/ "+
		"all the same), and the libraries\n", mfc, commas(mfcBytes), mfcDone)
}

// claim writes claims/0xADDRESS.txt and returns the exit code.
func (p *project) claim(w io.Writer, address uint32, state, who, note, today string) (int, error) {
	row := p.functions[address]
	switch {
	case who == "":
		_, _ = fmt.Fprintln(w, "SETUP a claim needs a name: a handle or the name of the agent")
		return 2, nil
	case row == nil || !row.ofProgram() || row.madeByCompiler():
		_, _ = fmt.Fprintf(w, "FAIL 0x%08x is no item of the queue. Do: reddington tools next list\n", address)
		return 1, nil
	case state == "stuck" && note == "":
		_, _ = fmt.Fprintln(w, `SETUP say what is known, like "first difference at +0x1c, exe movsx, ours mov; tried: short"`)
		return 2, nil
	}
	if _, done := p.done[address]; done && state == "claimed" {
		_, _ = fmt.Fprintf(w, "FAIL 0x%08x is already marked MATCH in %s/\n", address, p.places.Src)
		return 1, nil
	}
	path := p.targetFile(row)
	for _, a := range sortedKeys(p.claims) {
		if c := p.claims[a]; c.State == "claimed" && c.File == path && c.Who != who {
			_, _ = fmt.Fprintf(w, "FAIL %s is taken: 0x%08x by %s since %s. Do: take another item, or ask them\n",
				path, a, c.Who, c.Date)
			return 1, nil
		}
	}
	if err := os.MkdirAll(filepath.Join(p.root, filepath.FromSlash(p.places.Claims)), 0o750); err != nil {
		return 0, err
	}
	name := fmt.Sprintf("%s/0x%08x.txt", p.places.Claims, address)
	text := fmt.Sprintf("state: %s\nwho: %s\ndate: %s\nfile: %s\nnote: %s\n",
		state, who, today, path, strings.Join(strings.Fields(note), " "))
	//nolint:gosec // G306: a file of the project's tree, committed
	if err := os.WriteFile(filepath.Join(p.root, filepath.FromSlash(name)), []byte(text), 0o644); err != nil {
		return 0, err
	}
	_, _ = fmt.Fprintf(w, "OK 0x%08x (%s) is %s by %s. Commit %s\n", address, path, state, who, name)
	return 0, nil
}

const usage = "usage: next check | list [N] | claim ADDRESS NAME | stuck ADDRESS NAME NOTE | release ADDRESS"

// Run does one verb of the queue of the program whose files are at places below root. Exit 0 done, 1 refused or unsound,
// 2 bad arguments or setup.
func Run(root string, places Places, args []string, stdout, stderr io.Writer) int {
	code, err := run(root, places, args, stdout)
	switch {
	case errors.Is(err, errSetup):
		_, _ = fmt.Fprintln(stdout, "SETUP "+strings.TrimPrefix(err.Error(), errSetup.Error()+": "))
		return 2
	case err != nil:
		_, _ = fmt.Fprintf(stderr, "next: %v\n", err)
		return 2
	}
	return code
}

func run(root string, places Places, args []string, stdout io.Writer) (int, error) {
	bad := func() (int, error) {
		_, _ = fmt.Fprintln(stdout, "SETUP "+usage)
		return 2, nil
	}
	if len(args) == 0 {
		return bad()
	}
	verb, rest := args[0], args[1:]
	var address uint32
	n := 20
	switch verb {
	case "check":
		if len(rest) != 0 {
			return bad()
		}
	case "list":
		if len(rest) > 1 {
			return bad()
		}
		if len(rest) == 1 {
			v, err := strconv.Atoi(rest[0])
			if err != nil {
				return bad()
			}
			n = v
		}
	case "claim", "stuck", "release":
		want := map[string]int{"claim": 2, "stuck": 3, "release": 1}[verb]
		if len(rest) != want {
			return bad()
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(rest[0]), "0x"), 16, 32)
		if err != nil {
			return bad()
		}
		address = uint32(v)
	default:
		return bad()
	}
	p, err := load(root, places)
	if err != nil {
		return 0, err
	}
	switch verb {
	case "claim":
		return p.claim(stdout, address, "claimed", rest[1], "", time.Now().Format(time.DateOnly))
	case "stuck":
		return p.claim(stdout, address, "stuck", rest[1], rest[2], time.Now().Format(time.DateOnly))
	case "release":
		name := fmt.Sprintf("%s/0x%08x.txt", places.Claims, address)
		err := os.Remove(filepath.Join(root, filepath.FromSlash(name)))
		if errors.Is(err, fs.ErrNotExist) {
			_, _ = fmt.Fprintf(stdout, "FAIL there is no claim for 0x%08x\n", address)
			return 1, nil
		}
		if err != nil {
			return 0, err
		}
		_, _ = fmt.Fprintf(stdout, "OK 0x%08x is free again. Commit the deleted file %s\n", address, name)
		return 0, nil
	}
	queue, err := readTable(root, places.Tables, "queue.csv")
	if err != nil {
		return 0, err
	}
	if verb == "list" {
		p.list(stdout, queue, n)
		return 0, nil
	}
	if problems := checkQueue(queue, p.functions); len(problems) > 0 {
		_, _ = fmt.Fprintf(stdout, "FAIL %s/queue.csv: %s\n", places.Tables, problems[0])
		return 1, nil
	}
	_, _ = fmt.Fprintf(stdout, "OK %s/queue.csv: %d functions\n", places.Tables, len(queue))
	return 0, nil
}
