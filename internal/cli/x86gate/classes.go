package x86gate

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/classes"
	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/family/msvc"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seedgen"
	"reddington/internal/settings"
)

// classReaderFor returns the family's reader of class names and type records for a compiler profile. Only the Microsoft
// family has one; Borland's type descriptors are decoded by typeinfo and no class reader reads them yet.
func classReaderFor(compiler string) (family.ClassReader, error) {
	if compiler == "" {
		compiler = "msvc"
	}
	prof, _, ok := family.ForCompilerID(compiler)
	if !ok {
		return nil, fmt.Errorf("--compiler %q is not a compiler profile; the ones that read classes belong to the "+
			"msvc family", compiler)
	}
	if prof.Family != "msvc" {
		return nil, fmt.Errorf("--compiler %s is a %s compiler: the classes command reads Visual C++ names and "+
			"run-time type information only, and the Borland reader is not written (typeinfo decodes one Borland "+
			"type descriptor at a time)", compiler, prof.Family)
	}
	return msvc.Family{}, nil
}

// siteSummary says how many new-expressions the report could tie to a class, by what, and how many it could not.
func siteSummary(sites []classes.SiteRow) string {
	by := map[string]int{}
	for _, s := range sites {
		if s.Class == "" {
			by["none"]++
		} else {
			by[s.Basis]++
		}
	}
	return fmt.Sprintf("tied to a class by name %d, by table %d, by slot export %d, inferred from calls %d, tied to "+
		"none %d", by["name"], by["vtable store"], by["slot export"], by["calls"], by["none"])
}

// validPrefix reports whether the include prefix is a relative folder name that stays below include/.
func validPrefix(prefix string) bool {
	return prefix != "" && !strings.ContainsAny(prefix, `\:*?"<>|`) && !strings.Contains(prefix, "..") &&
		!strings.HasPrefix(prefix, "/")
}

// runClasses reads the C++ classes of a program: it groups the exported member functions by class, scans each for the
// bytes of its object that it reads and writes, merges them into one layout per class and writes one header per class
// under OUT/include/PREFIX/, with classes.csv, methods.csv and conflicts.csv beside them. The virtual function tables,
// the sizes passed to operator new and the bases come from the compiler's type records and from the constructors.
func runClasses(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate classes", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.Target)
	out := set.String(settings.X86Out)
	compiler := set.String(settings.X86Compiler)
	prefix := set.String(settings.X86IncludePrefix)
	newAddrs := set.List(settings.X86OperatorNew)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "classes: "+err.Error())
	}
	if *target == "" || *out == "" {
		return usageError(stderr, "classes needs --target and --out")
	}
	if !validPrefix(*prefix) {
		return usageError(stderr, "classes: --include-prefix is a relative folder name such as ds")
	}
	reader, err := classReaderFor(*compiler)
	if err != nil {
		return usageError(stderr, "classes: "+err.Error())
	}
	var given []uint32
	for _, a := range *newAddrs {
		v, err := strconv.ParseUint(a, 0, 32)
		if err != nil {
			return usageError(stderr, "classes: --operator-new is an address such as 0x0040a1b0: "+a)
		}
		given = append(given, uint32(v))
	}
	if _, err := os.Stat(*out); err == nil {
		return usageError(stderr, "classes: "+*out+" exists; each run writes a new folder")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "classes: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "classes: "+err.Error())
	}
	rep, err := classes.Build(img, classes.Options{Reader: reader, OperatorNew: given, Extent: seedgen.Extent})
	if err != nil {
		return usageError(stderr, "classes: "+err.Error())
	}
	headers := rep.Headers(*prefix)
	files := map[string]string{
		"classes.csv":   rep.CSVClasses(headers),
		"methods.csv":   classes.CSVMethods(rep.Rows(headers)),
		"conflicts.csv": rep.CSVConflicts(),
		"newsites.csv":  rep.CSVSites(),
		"tables.csv":    rep.CSVTables(),
	}
	for _, h := range headers {
		files[h.Path] = h.Text
	}
	for name, text := range files {
		path := filepath.Join(*out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return usageError(stderr, "classes: "+err.Error())
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a header and reports
			return usageError(stderr, "classes: "+err.Error())
		}
	}
	n := rep.Count()
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(stdout, format+"\n", a...) }
	say("classes: %d (members read for %d, a size for %d, bases for %d, a virtual table for %d), %d members, "+
		"%d conflicts (%d of size)", n.Classes, n.WithMembers, n.WithSize, n.WithBases, n.WithVTable, n.Members,
		n.Conflicts, n.SizeConflicts)
	say("exports: %d, decorated %d, not read %d; member functions scanned: %d; headers: %d", rep.Exports,
		rep.Decorated, rep.Unparsed, rep.Scanned, len(headers))
	say("type records: %d classes; new-expressions with a constructor: %d (%s)", rep.RTTIClasses, rep.NewSites,
		siteSummary(rep.Sites))
	t := rep.CountTables()
	say("tables stored by constructors: %d (named by the program %d, tied by slot export %d, a class or one derived "+
		"from it %d, slots naming several classes %d, unattributed %d); with one size %d, several sizes %d, a base "+
		"table %d; a size below what the constructor writes %d", t.Tables, t.Named, t.BySlots, t.Derived, t.Conflicting,
		t.Unattributed, t.WithSize, t.SizeConflicts, t.WithBase, t.Contradicted)
	checks, contradicted := rep.SizeChecks(), 0
	for _, c := range checks {
		if c.Contradicted {
			contradicted++
			say("size contradicted: %s is %d bytes, its last member ends at %d", c.Class.Name, c.Class.Size, c.End)
		}
	}
	say("class sizes checked against the members: %d, contradicted by a member past the end %d", len(checks),
		contradicted)
	if n := rep.Count().NoHeader; n > 0 {
		say("classes without a header: %d (template instances, classes nested in another class, and names that are "+
			"not plain identifiers)", n)
	}
	switch {
	case len(rep.OperatorNew) > 0:
		say("operator new: %#x (%s)", rep.OperatorNew, rep.OperatorNewSource)
	case len(rep.NewCandidates) > 0:
		var parts []string
		for _, c := range rep.NewCandidates {
			parts = append(parts, fmt.Sprintf("%#08x (%d calls)", c.Address, c.Sites))
		}
		say("operator new: not named, so no size was read; the likeliest: %s; pass the right one with "+
			"--operator-new", strings.Join(parts, ", "))
	default:
		_, _ = fmt.Fprintln(stdout, "operator new: not named, and no function looks like it; no size was read")
	}
	if rep.SitesError != nil {
		_, _ = fmt.Fprintln(stderr, "classes: the new-expressions were not read, so no size comes from them: "+
			rep.SitesError.Error())
	}
	for _, m := range rep.UnparsedNames {
		_, _ = fmt.Fprintln(stderr, "not read: "+m)
	}
	return 0
}
