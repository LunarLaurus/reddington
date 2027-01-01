package x86gate

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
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
	"reddington/internal/adapters/x86/object"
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
// archives (Microsoft) or OMF libraries (Borland), or signature stores made from either with --write-store, given with
// --lib or as arguments. No bytes of the program or the libraries are written.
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
	storeDir := set.String(settings.X86WriteStore)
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
	if *storeDir != "" {
		if len(paths) == 0 {
			return usageError(stderr, "libmatch --write-store needs at least one library (--lib or an argument)")
		}
		if err := writeStores(*storeDir, paths, stdout); err != nil {
			return fail(err)
		}
		return 0
	}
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
		longest = max(longest, c.Size())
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

// libraryCandidates reads the functions of one library file, or of its signature store. A member that does not read as
// an object is counted in skipped under the reason, which is how an import record or a non-i386 member shows.
func libraryCandidates(path string, skipped map[string]int) ([]libmatch.Candidate, error) {
	lib, err := readLibrary(path, false)
	if err != nil {
		return nil, err
	}
	for r, n := range lib.Skipped {
		skipped[r] += n
	}
	return lib.Functions, nil
}

// readLibrary reads a library or its signature store. A library is read for one kind of program: segments true gives the
// module code segments a 16-bit program is matched against, which only an OMF library has, and false the functions of a
// 32-bit one. A store holds what was written into it.
func readLibrary(path string, segments bool) (libmatch.Library, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a library the user names
	if err != nil {
		return libmatch.Library{}, err
	}
	if libmatch.IsStore(data) {
		lib, err := libmatch.DecodeStore(data)
		if err != nil {
			return lib, fmt.Errorf("%s: %w", path, err)
		}
		return lib, nil
	}
	if segments {
		return librarySegments(path, data)
	}
	return libraryFunctions(path, data)
}

func librarySegments(path string, data []byte) (libmatch.Library, error) {
	mods, err := omf.Modules(data)
	if err != nil {
		return libmatch.Library{}, fmt.Errorf("%s: %w", path, err)
	}
	return libmatch.Library{Modules: len(mods), Segments: libmatch.Shapes(mods)}, nil
}

func libraryFunctions(path string, data []byte) (libmatch.Library, error) {
	lib := libmatch.Library{Skipped: map[string]int{}}
	if len(data) > 0 && (data[0] == 0x80 || data[0] == 0x82) { // a single OMF object, such as the start-up C0W32.OBJ
		obj, err := omf.Parse(data)
		if err != nil {
			return lib, fmt.Errorf("%s: %w", path, err)
		}
		lib.Functions = libmatch.Candidates(filepath.Base(path), obj)
		lib.Bits = codeWidth(obj)
		return lib, nil
	}
	if len(data) > 0 && data[0] == omfLibraryMagic {
		mods, err := omf.Modules(data)
		if err != nil {
			return lib, fmt.Errorf("%s: %w", path, err)
		}
		for _, m := range mods {
			obj, err := omf.Parse(m.Data)
			if err != nil {
				lib.Skipped[reason(err)]++
				continue
			}
			lib.Functions = append(lib.Functions, libmatch.Candidates(m.Name, obj)...)
			lib.Bits = max(lib.Bits, codeWidth(obj))
		}
		return lib, nil
	}
	members, err := coff.Members(data)
	if err != nil {
		return lib, fmt.Errorf("%s: %w", path, err)
	}
	lib.Bits = 32 // the COFF reader takes i386 objects only
	for _, m := range members {
		obj, err := coff.Parse(m.Data)
		if err != nil {
			lib.Skipped[reason(err)]++
			continue
		}
		lib.Functions = append(lib.Functions, libmatch.Candidates(m.Name, obj)...)
	}
	return lib, nil
}

// codeWidth is the width of an OMF object's code: 32 if a code segment uses 32-bit addressing, else 16, and 0 for an
// object with no code.
func codeWidth(obj *object.Object) int {
	width := 0
	for _, s := range obj.Segments {
		switch {
		case !s.Code:
		case s.Use32:
			return 32
		default:
			width = 16
		}
	}
	return width
}

// writeStores writes the signature store of each library into dir, as NAME.sig.gz in lower case. An OMF library gives
// both its functions and its module segments, so one store serves 16-bit and 32-bit programs.
func writeStores(dir string, paths []string, stdout io.Writer) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: files to commit
		return err
	}
	written := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // G304: a library the user names
		if err != nil {
			return err
		}
		if libmatch.IsStore(data) {
			return fmt.Errorf("%s is already a signature store", path)
		}
		lib, err := libraryFunctions(path, data)
		if err != nil {
			return err
		}
		if len(data) > 0 && data[0] == omfLibraryMagic {
			seg, err := librarySegments(path, data)
			if err != nil {
				return err
			}
			lib.Modules, lib.Segments = seg.Modules, seg.Segments
		}
		lib.Name = filepath.Base(path)
		sum := sha256.Sum256(data)
		lib.SHA256 = hex.EncodeToString(sum[:])
		out := filepath.Join(dir, strings.ToLower(lib.Name)+".sig.gz")
		if first, ok := written[out]; ok {
			return fmt.Errorf("%s and %s would both be %s", first, path, out)
		}
		written[out] = path
		encoded, err := libmatch.EncodeStore(lib)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, encoded, 0o644); err != nil { //nolint:gosec // G306: a file to commit
			return err
		}
		_, _ = fmt.Fprintf(stdout, "%s: %d functions, %d segments\n", out, len(lib.Functions), len(lib.Segments))
	}
	return nil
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
