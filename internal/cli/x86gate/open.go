package x86gate

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/ehparent"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/openlist"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/layout"
	"reddington/internal/settings"
	"reddington/internal/tools/headers"
)

// runOpen writes a project's open list, .reddington/open.toml: the program functions that no matched list or source
// header holds yet, largest gap first, as a worker runs them. With --check it writes nothing and exits 1, naming the
// first line that differs, when the file on disk is not what a fresh build gives. See openlist for the rules.
func runOpen(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("reddington-x86gate open", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	set := settings.New(fl, settings.ProcessEnv)
	table := set.String(settings.X86Table)
	ghidra := set.String(settings.X86Ghidra)
	matched := set.List(settings.X86Matched)
	src := set.String(settings.X86Src)
	prefix := set.String(settings.ScaffoldPrefix)
	end := set.String(settings.X86OpenEnd)
	last := set.String(settings.X86OpenLast)
	lastNote := set.String(settings.X86OpenLastNote)
	header := set.String(settings.X86OpenHeader)
	record := set.String(settings.X86Record)
	target := set.String(settings.X86Target)
	symbols := set.String(settings.X86SymbolsFile)
	sourceDir := set.String(settings.X86OpenSourceDir)
	out := set.String(settings.X86Out.WithDefault(filepath.Join(".reddington", "open.toml")))
	check := set.Bool(settings.X86Check)
	findParents := set.Bool(settings.X86FindParents)
	keepMarks := set.Bool(settings.X86KeepMarks)
	candidates := set.String(settings.X86Candidates)
	drafted := set.Bool(settings.X86OpenDrafted)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if *findParents && *keepMarks {
		return usageError(stderr, "open: --find-parents reads the marks from the program and --keep-marks from the file: give one")
	}
	if *findParents && (*table == "" || *target == "") {
		return usageError(stderr, "open --find-parents reads the program's bytes and its function table: give --target and --table")
	}
	if (*table != "") && (*ghidra != "") || (*table == "" && *ghidra == "" && *symbols == "") {
		return usageError(stderr, "open needs one start source: --table (tables/functions.csv), --ghidra (a plain start list), "+
			"or --symbols (a 16-bit program's .SYM file, with --target)")
	}
	if err := inProgram(set); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if err := fillFromProgram(prefix, end, sourceDir); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if err := fillFromRecord(*record, prefix, end); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	o := openlist.Options{Prefix: *prefix, Matched: map[uint32]bool{}, SourceDir: *sourceDir}
	var err error
	if *table != "" || *ghidra != "" {
		o.Starts, err = readOpenStarts(*table, *ghidra)
	}
	if err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if err := fillSegmented(&o, *table != "" || *ghidra != "", *target, *symbols); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if len(o.Starts) == 0 || !o.Starts[0].Segmented {
		if o.End, err = parseOpenEnd(*end); err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
	}
	if *findParents {
		if o.Parents, err = readParents(*table, *candidates, *target); err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
	}
	if *keepMarks {
		if o.Parents, err = readMarks(*out, *prefix); err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
	}
	for _, list := range *matched {
		got, err := openlist.MatchedFromList(list)
		if err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
		for a := range got {
			o.Matched[a] = true
		}
	}
	if *src != "" {
		got, err := openlist.MatchedFromHeaders(*src)
		if err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
		for a := range got {
			o.Matched[a] = true
		}
	}
	if err := readOpenExtras(&o, *last, *lastNote, *header); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if *drafted {
		if o.Draft, err = draftsOfProgram(*target); err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
	}
	// A renamed open function is listed under its guessed name.
	o.Guessed = map[uint32]string{}
	folder := *sourceDir
	if folder == "" {
		folder = "src"
	}
	if err := eachName(folder, func(_ string, n headers.Name) error {
		o.Guessed[n.VA] = n.Name
		return nil
	}); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return usageError(stderr, "open: "+err.Error())
	}
	text, n, err := openlist.Generate(o)
	if err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if *keepMarks {
		if err := checkMarksKept(text, o.Parents); err != nil {
			return usageError(stderr, "open: "+err.Error())
		}
	}
	return finishOpen(*out, text, n, *check, stdout, stderr)
}

// draftsOfProgram reads what a source's header line, "// 1:0040 OPEN flags=/Ox size=12", says of its function. A header
// with no size= leaves the program to say: the gap without the nop padding at its end.
func draftsOfProgram(target string) (func(uint32, int, string) (openlist.Draft, bool), error) {
	data, err := os.ReadFile(target) //nolint:gosec // G304: the program the operator names
	if err != nil {
		return nil, err
	}
	img, err := ne.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("--drafted needs a 16-bit program: %w", err)
	}
	return func(address uint32, gap int, path string) (openlist.Draft, bool) {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a source of the project, named by the list being written
		if err != nil {
			return openlist.Draft{}, false
		}
		d := openlist.Draft{Size: gap, BasedExterns: bytes.Contains(raw, []byte("__based(__segname"))}
		if code, err := img.Bytes(int(address>>16), int(address&0xffff), gap); err == nil {
			n := len(code)
			for n > 0 && code[n-1] == 0x90 {
				n--
			}
			if n > 0 {
				d.Size = n
			}
		}
		line, _, _ := strings.Cut(string(raw), "\n")
		line = strings.TrimRight(line, "\r")
		if _, rest, found := strings.Cut(line, " flags="); found {
			d.Flags = strings.TrimSpace(rest[:gate.FlagsValueEnd(rest)])
		}
		if _, rest, found := strings.Cut(line, " size="); found {
			value, _, _ := strings.Cut(rest, " ")
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				d.Size = n
			}
		}
		return d, true
	}, nil
}

// readMarks reads the with-parent marks of the open list on disk: the address of each marked entry and of its parent, which
// is named <prefix>_<address>. A file that does not exist has none. A parent in any other form is an error: the mark would
// be written back as another name.
func readMarks(path, prefix string) (map[uint32]uint32, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the list the operator names
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	list, err := gate.ParseFunctions(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	marks := map[uint32]uint32{}
	for _, f := range list {
		if f.Lease != gate.LeaseWithParent {
			continue
		}
		hex, ok := strings.CutPrefix(f.Parent, prefix+"_")
		v, perr := strconv.ParseUint(hex, 16, 32)
		if !ok || len(hex) != 8 || perr != nil {
			return nil, fmt.Errorf("the mark on %s names the parent %q, which is not %s_ and eight hexadecimal digits", f.Name, f.Parent, prefix)
		}
		marks[f.Address] = uint32(v)
	}
	return marks, nil
}

// checkMarksKept refuses a list in which a mark read from the file found no open function to stand on: the table or the matched
// list moved on, and the mark would be dropped without a word.
func checkMarksKept(text string, marks map[uint32]uint32) error {
	list, err := gate.ParseFunctions([]byte(text))
	if err != nil {
		return err
	}
	kept := 0
	for _, f := range list {
		if f.Lease == gate.LeaseWithParent {
			kept++
		}
	}
	if kept != len(marks) {
		return fmt.Errorf("the file marks %d functions with a parent, but only %d of them are open functions now: "+
			"find the parents again with --find-parents", len(marks), kept)
	}
	return nil
}

// readParents finds the exception unwind funclets of the program and the function each belongs to. The functions are the
// table's program rows and, when the file exists, the candidates table's: a parent the table does not trust yet is still the
// function that holds the code.
func readParents(table, candidates, target string) (map[uint32]uint32, error) {
	read := func(path string) ([]census.Row, error) {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a table the operator names
		if err != nil {
			return nil, err
		}
		rows, err := census.ReadTable(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return rows, nil
	}
	rows, err := read(table)
	if err != nil {
		return nil, err
	}
	var more []census.Row
	if candidates != "" {
		if more, err = read(candidates); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	data, err := os.ReadFile(target) //nolint:gosec // G304: the program the operator names
	if err != nil {
		return nil, err
	}
	img, err := pe.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", target, err)
	}
	var starts []uint32
	var owners []ehparent.Func
	for _, r := range rows {
		starts = append(starts, r.Address)
		owners = append(owners, ehparent.Func{Address: r.Address, Size: r.Size})
	}
	for _, r := range more {
		owners = append(owners, ehparent.Func{Address: r.Address, Size: r.Size})
	}
	return ehparent.Find(img, starts, owners), nil
}

// fillSegmented completes the options of a 16-bit program: the length of each code segment, read from the program, which
// bounds every gap; and, with a .SYM file, the names of the starts, and the starts themselves when no table or list gave
// any. It does nothing for a 32-bit program's starts.
func fillSegmented(o *openlist.Options, startsGiven bool, target, symbols string) error {
	if startsGiven && (len(o.Starts) == 0 || !o.Starts[0].Segmented) {
		return nil
	}
	if target == "" {
		return errors.New("a 16-bit program's gaps are bounded by its segments: give --target, the program itself")
	}
	data, err := os.ReadFile(target) //nolint:gosec // G304: the program the operator names
	if err != nil {
		return err
	}
	img, err := ne.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	o.SegmentEnds = map[uint32]uint32{}
	for _, s := range img.Segments {
		if s.Code {
			o.SegmentEnds[uint32(s.Number&0xffff)] = uint32(min(len(s.Data), 0x10000))
		}
	}
	if symbols == "" {
		return nil
	}
	raw, err := os.ReadFile(symbols) //nolint:gosec // G304: the symbol file the operator names
	if err != nil {
		return err
	}
	syms, err := mapsym.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", symbols, err)
	}
	isCode := func(seg uint16) bool { _, ok := o.SegmentEnds[uint32(seg)]; return ok }
	starts, names := openlist.StartsFromSymbols(syms, isCode)
	o.Names = names
	if !startsGiven {
		o.Starts = starts
	}
	return nil
}

// finishOpen compares the text with the file on disk (check) or writes it.
func finishOpen(path, text string, n int, check bool, stdout, stderr io.Writer) int {
	if check {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the list the operator names
		switch {
		case errors.Is(err, fs.ErrNotExist):
			_, _ = fmt.Fprintf(stdout, "FAIL: %s is missing; a fresh build has %d open functions\n", path, n)
			return 1
		case err != nil:
			return usageError(stderr, "open: "+err.Error())
		}
		if d := openlist.FirstDifference(string(raw), text); d != "" {
			_, _ = fmt.Fprintf(stdout, "FAIL: %s is out of date, first difference at %s; run open without --check\n", path, d)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "PASS: %s is current (%d open functions)\n", path, n)
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a list to commit
		return usageError(stderr, "open: "+err.Error())
	}
	_, _ = fmt.Fprintf(stdout, "open: wrote %s, %d open functions\n", path, n)
	return 0
}

// fillFromProgram sets, in a repository with [[version]] entries, the prefix, the code end and the source folder of the
// program the command acts on where the flags left them empty.
func fillFromProgram(prefix, end, sourceDir *string) error {
	place, err := layout.Find(".")
	if err != nil || len(place.Record.Versions) == 0 {
		return err
	}
	unit, err := place.Select()
	if err != nil {
		return err
	}
	for _, f := range []struct {
		into  *string
		value string
	}{{prefix, unit.File.Prefix}, {end, unit.File.CodeEnd}, {sourceDir, unit.Src()}} {
		if *f.into == "" {
			*f.into = f.value
		}
	}
	return nil
}

// scaffoldRecord is the part of .reddington/scaffold.toml the open list reads.
type scaffoldRecord struct {
	Prefix  string `toml:"prefix"`
	CodeEnd string `toml:"code_end"`
}

// fillFromRecord sets the prefix and the code end from the scaffold record where the flags left them empty. A record that
// does not exist is no error: the flags then have to hold both.
func fillFromRecord(path string, prefix, end *string) error {
	if *prefix != "" && *end != "" {
		return nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the record the operator names
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec scaffoldRecord
	if err := toml.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if *prefix == "" {
		*prefix = rec.Prefix
	}
	if *end == "" {
		*end = rec.CodeEnd
	}
	return nil
}

// parseOpenEnd reads the end of the code, 0x followed by hexadecimal.
func parseOpenEnd(text string) (uint32, error) {
	if text == "" {
		return 0, errors.New("the end of the code is needed: give --end or a record with code_end")
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(text), "0x"), 16, 32)
	if err != nil {
		return 0, fmt.Errorf("--end %q is not an address", text)
	}
	return uint32(v), nil
}

// readOpenStarts reads the start table or the plain start list, whichever is named.
func readOpenStarts(table, ghidra string) ([]openlist.Start, error) {
	if table != "" {
		return readWith(table, openlist.ReadTable)
	}
	return readWith(ghidra, openlist.ReadStarts)
}

// readOpenExtras reads the optional files: the addresses that go last, the note above them and the header.
func readOpenExtras(o *openlist.Options, last, lastNote, header string) error {
	if last != "" {
		got, err := readWith(last, openlist.ReadAddresses)
		if err != nil {
			return err
		}
		o.Last = got
	}
	for _, f := range []struct {
		path string
		into *string
	}{{lastNote, &o.LastNote}, {header, &o.Header}} {
		if f.path == "" {
			continue
		}
		raw, err := os.ReadFile(f.path) //nolint:gosec // G304: a file the operator names
		if err != nil {
			return err
		}
		*f.into = string(raw)
	}
	return nil
}
