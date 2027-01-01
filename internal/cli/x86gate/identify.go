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
	"strings"

	"reddington/internal/adapters/x86/codemap"
	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/identify"
	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/survey"
	"reddington/internal/settings"
)

// runIdentify ranks the toolsets whose signature stores are below --stores by how much of the program each one names,
// and prints what the program says about its linker and compilers. It reads the program and the stores and writes
// nothing.
func runIdentify(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate identify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	stores := set.String(settings.X86Stores)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "identify: "+err.Error())
	}
	if *target == "" {
		return usageError(stderr, "identify needs --target")
	}
	sets, err := loadStores(*stores, set.Source(settings.X86Stores.Key) != "default")
	if err != nil {
		return usageError(stderr, "identify: "+err.Error())
	}
	if len(sets) == 0 {
		return usageError(stderr, fmt.Sprintf("identify: no signature store below %s (make one with libmatch --write-store %s/TOOLSET)",
			*stores, *stores))
	}
	if err := writeIdentification(stdout, *target, *table, sets); err != nil {
		return usageError(stderr, "identify: "+err.Error())
	}
	return 0
}

// thisProgram is the path of the running program; a test replaces it.
var thisProgram = os.Executable

// loadStores reads the signature stores below dir. When --stores was not given and dir holds none, it reads the
// directory of that name beside this program, where a release puts its stores.
func loadStores(dir string, given bool) ([]identify.Toolset, error) {
	sets, err := identify.LoadStores(dir)
	if given || len(sets) > 0 || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return sets, err
	}
	exe, exeErr := thisProgram()
	if exeErr != nil {
		return sets, err
	}
	// A link named reddington-<tool> may live elsewhere than the program it points at.
	if resolved, resolveErr := filepath.EvalSymlinks(exe); resolveErr == nil {
		exe = resolved
	}
	beside, besideErr := identify.LoadStores(filepath.Join(filepath.Dir(exe), dir))
	if errors.Is(besideErr, fs.ErrNotExist) || besideErr == nil && len(beside) == 0 {
		return sets, err
	}
	return beside, besideErr
}

// surveyIdentification prints the ranking for the survey's target when there is a store of the program's width to read;
// a project without one gets the survey alone.
func surveyIdentification(stdout io.Writer, target, stores string, given bool) error {
	sets, err := loadStores(stores, given)
	switch {
	case errors.Is(err, fs.ErrNotExist) || err == nil && len(sets) == 0:
		return nil
	case err != nil:
		return err
	}
	data, err := os.ReadFile(target) //nolint:gosec // G304: the program the user names
	if err != nil {
		return err
	}
	bits := 32
	if _, err := ne.Parse(data); err == nil {
		bits = 16
	}
	if !identify.Serves(sets, bits) {
		return nil
	}
	return writeIdentification(stdout, target, "", sets)
}

// writeIdentification prints the program's linker and header evidence and the ranking. table, when given, is the
// function table of a 32-bit program; without it the starts are the targets of the program's near calls.
func writeIdentification(stdout io.Writer, target, table string, sets []identify.Toolset) error {
	data, err := os.ReadFile(target) //nolint:gosec // G304: the program the user names
	if err != nil {
		return err
	}
	if img, nerr := ne.Parse(data); nerr == nil {
		_, _ = fmt.Fprintln(stdout, "16-bit program: a NE file has no Rich header")
		writeRanking(stdout, identify.RankNE(img, sets), "library segments placed", true)
		return nil
	}
	img, err := pe.Parse(data)
	if err != nil {
		return err
	}
	linker, err := survey.LinkerVersion(data)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "linker %s\n", linker)
	writeRich(stdout, data)
	starts, from := identify.CallTargets(img), "targets of near calls"
	if table != "" {
		if starts, err = readStartsFile(table); err != nil {
			return err
		}
		from = table
	}
	_, _ = fmt.Fprintf(stdout, "%d function starts (%s)\n", len(starts), from)
	window := func(longest int) libmatch.Window { return windowOf(img, longest) }
	writeRanking(stdout, identify.RankPE(starts, window, sets), "functions named", false)
	return nil
}

// readStartsFile reads function starts from a table with an address column (tables/functions.csv) or from a plain list
// of one 0x address per line (ghidra_functions.txt).
func readStartsFile(path string) ([]uint32, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a list the operator names
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "0x") && !strings.Contains(line, ",") {
			return codemap.ParseStarts(bytes.NewReader(data))
		}
		break
	}
	return readStarts(path)
}

// writeRich prints each entry of the program's Rich header with the compiler profiles measured to write it.
func writeRich(stdout io.Writer, data []byte) {
	entries, ok, err := pe.RichHeader(data)
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "Rich header: cannot be read: %v\n", err)
		return
	}
	if !ok {
		_, _ = fmt.Fprintln(stdout, "no Rich header")
		return
	}
	for _, e := range entries {
		var names []string
		for _, p := range family.Profiles {
			for _, id := range p.CompIDs {
				if id == e.CompID {
					names = append(names, p.ID)
					break
				}
			}
		}
		line := fmt.Sprintf("Rich header: product %#x build %d (%d objects)", e.Product(), e.Build(), e.Count)
		if len(names) > 0 {
			line += ": written by " + strings.Join(names, ", ")
		}
		_, _ = fmt.Fprintln(stdout, line)
	}
}

// writeRanking prints one line for each toolset, best first. A toolset that names nothing is listed too.
func writeRanking(stdout io.Writer, scores []identify.Score, what string, bytes bool) {
	for i, s := range scores {
		line := fmt.Sprintf("%2d. %s: %d %s, %d by this toolset alone", i+1, s.Toolset, s.Matched, what, s.Only)
		if bytes {
			line += fmt.Sprintf(", %d bytes", s.Bytes)
		}
		_, _ = fmt.Fprintln(stdout, line)
	}
}
