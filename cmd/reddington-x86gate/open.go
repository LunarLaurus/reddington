package main

import (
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

	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/openlist"
	"reddington/internal/settings"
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
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	if (*table != "") && (*ghidra != "") || (*table == "" && *ghidra == "" && *symbols == "") {
		return usageError(stderr, "open needs one start source: --table (tables/functions.csv), --ghidra (a plain start list), "+
			"or --symbols (a 16-bit program's .SYM file, with --target)")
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
	text, n, err := openlist.Generate(o)
	if err != nil {
		return usageError(stderr, "open: "+err.Error())
	}
	return finishOpen(*out, text, n, *check, stdout, stderr)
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
