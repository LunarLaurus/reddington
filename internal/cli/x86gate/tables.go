package x86gate

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/borlandtables"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/settings"
)

// runTables writes, or checks, the tables of a Borland program's classes and virtual tables. Exit 0 written or equal, 1 the
// tables differ, 2 the program could not be read, 3 bad arguments.
func runTables(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate tables", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.X86Target)
	out := set.String(settings.X86Out.WithDefault("tables"))
	check := set.Bool(settings.X86Check)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "tables: "+err.Error())
	}
	if err := inProgram(set); err != nil {
		return usageError(stderr, "tables: "+err.Error())
	}
	if fs.NArg() != 0 || *target == "" {
		return usageError(stderr, "tables: give --target, the program to read")
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "tables: %v\n", err)
		return 2
	}
	raw, err := os.ReadFile(*target) //nolint:gosec // G304: the program the person named
	if err != nil {
		return fail(err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return fail(err)
	}
	memory, err := borlandtables.FromPE(img)
	if err != nil {
		return fail(err)
	}
	tables := borlandtables.Tables(memory)
	var different, lines []string
	for _, t := range tables {
		if len(t.Rows) < 2 {
			return fail(fmt.Errorf("%s would be empty; is this the right program?", t.Name))
		}
		lines = append(lines, fmt.Sprintf("  %-22s %6d rows", t.Name, len(t.Rows)-1))
		path := filepath.Join(*out, t.Name)
		if !*check {
			if err := os.MkdirAll(*out, 0o750); err != nil {
				return fail(err)
			}
			if err := os.WriteFile(path, t.Text(), 0o644); err != nil { //nolint:gosec // G306: a file of the project's tree
				return fail(err)
			}
			continue
		}
		old, err := os.ReadFile(path) //nolint:gosec // G304: the table in the folder the person named
		if err != nil && !os.IsNotExist(err) {
			return fail(err)
		}
		if old = bytes.ReplaceAll(old, []byte("\r\n"), []byte("\n")); !bytes.Equal(old, t.Text()) {
			different = append(different, t.Name)
			a, b := strings.Split(string(old), "\n"), strings.Split(string(t.Text()), "\n")
			i := 0
			for i < len(a) && i < len(b) && a[i] == b[i] {
				i++
			}
			line := func(s []string) string {
				if i < len(s) {
					return s[i]
				}
				return "(end)"
			}
			lines = append(lines, fmt.Sprintf("    first difference in line %d. File: %.90s  Program: %.90s", i+1, line(a), line(b)))
		}
	}
	code := 0
	switch {
	case len(different) > 0:
		_, _ = fmt.Fprintf(stdout, "DIFFERENT: %s. Run the same command without --check to write them again.\n",
			strings.Join(different, ", "))
		code = 1
	case *check:
		_, _ = fmt.Fprintf(stdout, "OK: %d tables equal to the program\n", len(tables))
	default:
		_, _ = fmt.Fprintf(stdout, "OK: %d tables written to %s\n", len(tables), *out)
	}
	_, _ = fmt.Fprintln(stdout, strings.Join(lines, "\n"))
	return code
}
