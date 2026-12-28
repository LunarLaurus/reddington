package x86gate

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/coff"
	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/omf"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/settings"
)

// omfLibraryMagic is the first byte of an OMF library: its library header record.
const omfLibraryMagic = 0xf0

// exitCannotCheck is the exit code of --check when an input cannot be read.
const exitCannotCheck = 2

// runLibmatch names the functions of a 32-bit program that a library defines, by their bytes: the run-time library, MFC
// or any other library the linker copied in. Every function of each library is compared with the program at every function
// start of the table, outside the bytes its relocations fill, and counts when it fits exactly one start. The result is the
// table address,name that map reads with --rtl, or a project keeps as tables/mfc_functions.csv. Libraries are COFF
// archives (Microsoft) or OMF libraries (Borland), given with --lib or as arguments. No bytes of the program or the libraries are written.
func runLibmatch(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate libmatch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table.WithDefault(filepath.Join("tables", "functions.csv")))
	label := set.String(settings.X86Label)
	write := set.String(settings.X86Write)
	libs := set.List(settings.X86Lib)
	segment := set.Int(settings.X86Segment)
	callees := set.Bool(settings.X86Callees)
	checkTable := set.String(settings.X86CheckTable)
	checkKind := set.String(settings.X86CheckKind)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "libmatch: "+err.Error())
	}
	fail := func(err error) int {
		if *checkTable != "" { // a check that cannot read an input is a failure to check, not a usage error
			_, _ = fmt.Fprintln(stderr, "libmatch: "+err.Error())
			return exitCannotCheck
		}
		return usageError(stderr, "libmatch: "+err.Error())
	}
	paths := append(append([]string(nil), *libs...), flags.Args()...)
	if *target == "" || len(paths) == 0 {
		return usageError(stderr, "libmatch needs --target and at least one library (--lib or an argument)")
	}
	raw, err := os.ReadFile(*target)
	if err != nil {
		return fail(err)
	}
	if nimg, nerr := ne.Parse(raw); nerr == nil {
		if *checkTable != "" {
			return usageError(stderr, "libmatch: --check is for a 32-bit program")
		}
		return libmapNE(nimg, segment, &paths, stdout, stderr)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return fail(err)
	}
	starts, err := readStarts(*table)
	if err != nil {
		return fail(err)
	}
	var cands []libmatch.Candidate
	skipped := map[string]int{}
	for _, path := range paths {
		got, err := libraryCandidates(path, skipped)
		if err != nil {
			return fail(err)
		}
		cands = append(cands, got...)
	}
	longest := 0
	for _, c := range cands {
		longest = max(longest, len(c.Code))
	}
	res := libmatch.MatchWith(starts, windowOf(img, longest), cands, libmatch.Options{Callees: *callees})
	for _, line := range res.Lines {
		if *checkTable == "" {
			_, _ = fmt.Fprintln(stdout, line)
		}
	}
	reasons := make([]string, 0, len(skipped))
	for r := range skipped {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		_, _ = fmt.Fprintf(stderr, "libmatch: skipped %d library members: %s\n", skipped[r], r)
	}
	if *write != "" {
		if err := writeNameTable(*write, res.Rows); err != nil {
			return fail(err)
		}
	}
	if *checkTable != "" {
		want, err := readCheckTable(*checkTable, *checkKind)
		if err != nil {
			return fail(err)
		}
		return reportCheck(stdout, libmatch.CheckAgainst(res.Rows, want), *checkTable)
	}
	_, _ = fmt.Fprintf(stdout, "%d %s functions\n", len(res.Rows), *label)
	return 0
}

// libraryCandidates reads the functions of one library file. A member that does not read as an object is counted in
// skipped under the reason, which is how an import record or a non-i386 member shows.
func libraryCandidates(path string, skipped map[string]int) ([]libmatch.Candidate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a library the user names
	if err != nil {
		return nil, err
	}
	var out []libmatch.Candidate
	if len(data) > 0 && (data[0] == 0x80 || data[0] == 0x82) { // a single OMF object, such as the start-up C0W32.OBJ
		obj, err := omf.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return libmatch.Candidates(filepath.Base(path), obj), nil
	}
	if len(data) > 0 && data[0] == omfLibraryMagic {
		mods, err := omf.Modules(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, m := range mods {
			obj, err := omf.Parse(m.Data)
			if err != nil {
				skipped[reason(err)]++
				continue
			}
			out = append(out, libmatch.Candidates(m.Name, obj)...)
		}
		return out, nil
	}
	members, err := coff.Members(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, m := range members {
		obj, err := coff.Parse(m.Data)
		if err != nil {
			skipped[reason(err)]++
			continue
		}
		out = append(out, libmatch.Candidates(m.Name, obj)...)
	}
	return out, nil
}

// reason is an error's text without the part that names one object, so equal faults are counted together.
func reason(err error) string {
	text := err.Error()
	for _, sep := range []string{" in section ", ": section "} {
		if i := strings.Index(text, sep); i > 0 {
			text = text[:i]
		}
	}
	return text
}

// windowOf serves the program's bytes from a function start: at most n of them, and fewer where the section ends.
func windowOf(img *pe.Image, n int) libmatch.Window {
	return func(start uint32) []byte {
		for _, s := range img.Sections {
			size := s.RawSize
			if s.VirtualSize != 0 && s.VirtualSize < size {
				size = s.VirtualSize
			}
			if start < s.VA || start-s.VA >= size {
				continue
			}
			avail := int(size - (start - s.VA))
			b, err := img.ReadAt(start, min(avail, n))
			if err != nil {
				return nil
			}
			return b
		}
		return nil
	}
}

// readStarts reads the address column of a function table such as tables/functions.csv; lines that start with # are
// comments.
func readStarts(path string) ([]uint32, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a table the operator names
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.Comment = '#'
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no rows", path)
	}
	col := -1
	for i, c := range rows[0] {
		if strings.EqualFold(strings.TrimSpace(c), "address") {
			col = i
		}
	}
	if col < 0 {
		return nil, fmt.Errorf("%s: no address column in %v", path, rows[0])
	}
	var out []uint32
	for _, row := range rows[1:] {
		if col >= len(row) {
			return nil, errors.New(path + ": a row has no address")
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(row[col])), "0x"), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("%s: address %q: %w", path, row[col], err)
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

// writeNameTable writes the rows as address,name, the form map reads with --rtl.
func writeNameTable(path string, rows []libmatch.Row) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: a table to commit
			return err
		}
	}
	f, err := os.Create(path) //nolint:gosec // G304: a table path the operator names
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"address", "name"})
	for _, r := range rows {
		_ = w.Write([]string{fmt.Sprintf("0x%08x", r.Address), r.Name})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
