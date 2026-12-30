package x86gate

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/scaffold"
	"reddington/internal/settings"
)

// runScaffold writes a new decompilation repository for a target: the files every project has, then the files of the
// compiler's family. It reads the target for its hash, size and code section and never copies it.
func runScaffold(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate scaffold", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	out := set.String(settings.X86Out)
	target := set.String(settings.Target)
	compiler := set.String(settings.X86Compiler)
	ghidra := set.String(settings.X86Ghidra)
	o := scaffold.Options{}
	set.StringVar(&o.ID, settings.ScaffoldID)
	set.StringVar(&o.Title, settings.ScaffoldTitle)
	set.StringVar(&o.Publisher, settings.ScaffoldPublisher)
	set.StringVar(&o.Build, settings.ScaffoldBuild)
	set.StringVar(&o.Rights, settings.ScaffoldRights)
	set.StringVar(&o.Owner, settings.ScaffoldOwner)
	set.StringVar(&o.Prefix, settings.ScaffoldPrefix)
	set.StringVar(&o.Flags, settings.ScaffoldFlags)
	exeName := set.String(settings.X86ExeName)
	programs := set.List(settings.ScaffoldPrograms)
	set.StringVar(&o.Version, settings.ScaffoldGameVersion)
	set.StringVar(&o.VersionTitle, settings.ScaffoldGameVersionTitle)
	add := set.String(settings.ScaffoldAdd)
	refresh := set.String(settings.X86Refresh)
	migrate := set.String(settings.ScaffoldMigrate)
	check := set.Bool(settings.X86Check)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	if *migrate != "" {
		return runMigrate(*migrate, stdout, stderr)
	}
	if *refresh != "" {
		return runRefresh(*refresh, *check, stdout, stderr)
	}
	if *check {
		return usageError(stderr, "scaffold: --check goes with --refresh DIR: it compares the project's files with the template")
	}
	if *add != "" {
		return runAdd(*add, scaffold.Addition{Version: o.Version, VersionTitle: o.VersionTitle}, *programs, stdout, stderr)
	}
	if *out == "" || *target == "" || *compiler == "" || *ghidra == "" {
		return usageError(stderr, "scaffold needs --out, --target, --compiler and --ghidra")
	}
	p, ok := family.Lookup(*compiler)
	if !ok {
		return usageError(stderr, fmt.Sprintf("scaffold: no compiler profile %q; known: %s", *compiler,
			strings.Join(family.IDs(), ", ")))
	}
	o.Profile = p

	exe, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "scaffold: read target: "+err.Error())
	}
	sum := sha256.Sum256(exe)
	if o.Target, err = scaffold.ReadTarget(*target, hex.EncodeToString(sum[:])); err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	if *exeName != "" {
		o.Target.Name = *exeName
	}
	list, err := os.ReadFile(*ghidra)
	if err != nil {
		return usageError(stderr, "scaffold: read Ghidra list: "+err.Error())
	}
	if o.Ghidra, err = scaffold.ParseGhidra(list); err != nil {
		return usageError(stderr, "scaffold: Ghidra list "+*ghidra+": "+err.Error())
	}
	for _, spec := range *programs {
		p, err := readProgram(spec)
		if err != nil {
			return usageError(stderr, "scaffold: --program "+spec+": "+err.Error())
		}
		o.Programs = append(o.Programs, p)
	}

	res, err := scaffold.Write(*out, o)
	if err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	layer := "common files only: family " + p.Family + " has none of its own"
	if res.Overlay {
		layer = "common files and the " + p.Family + " family's"
	}
	_, _ = fmt.Fprintf(stdout, "scaffold: wrote %d files to %s (%s); %d Ghidra functions; code 0x%08x to 0x%08x, %d bytes "+
		"from the first function\n", len(res.Files), *out, layer, len(o.Ghidra), o.Target.CodeStart, o.Target.CodeEnd,
		res.CodeBytes)
	version := o.Version
	if version == "" {
		version = "base"
	}
	for _, p := range o.Programs {
		_, _ = fmt.Fprintf(stdout, "scaffold: program %s (%s) below targets/%s/%s: %d Ghidra functions; code 0x%08x to 0x%08x\n",
			p.Target.Name, p.Title, version, p.Prefix, len(p.Ghidra), p.Target.CodeStart, p.Target.CodeEnd)
	}
	return 0
}

// migrateOn switches --migrate on. It goes on in the release that moves the workflows' pin to one that reads versions.
const migrateOn = false

// runMigrate moves the repository at dir into the version folders and lists what it moved.
func runMigrate(dir string, stdout, stderr io.Writer) int {
	if !migrateOn {
		return usageError(stderr, "scaffold: --migrate is switched off until the next release: the workflows of a scaffolded "+
			"project still download a release that cannot read the version folders, so a moved repository would fail its "+
			"checks; nothing was moved")
	}
	moved, err := scaffold.Migrate(dir)
	if err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	if moved == nil {
		_, _ = fmt.Fprintln(stdout, "scaffold: the repository already has versions; nothing to move")
		return 0
	}
	for _, m := range moved {
		_, _ = fmt.Fprintf(stdout, "scaffold: moved %s to %s\n", m.From, m.To)
	}
	_, _ = fmt.Fprintf(stdout, "scaffold: %d moves; nothing is committed: read the changes, then commit them\n", len(moved))
	return 0
}

// runAdd adds the programs that --program names to a version of the repository at dir.
func runAdd(dir string, a scaffold.Addition, specs []string, stdout, stderr io.Writer) int {
	if a.Version == "" || len(specs) == 0 {
		return usageError(stderr, "scaffold: --add DIR needs --game-version and at least one --program")
	}
	for _, spec := range specs {
		p, err := readProgram(spec)
		if err != nil {
			return usageError(stderr, "scaffold: --program "+spec+": "+err.Error())
		}
		a.Programs = append(a.Programs, p)
	}
	folders, err := scaffold.Add(dir, a)
	if err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	_, _ = fmt.Fprintf(stdout, "scaffold: added %s\n", strings.Join(folders, ", "))
	return 0
}

// readProgram reads one --program value, EXE,title=TITLE,prefix=P,compiler=ID,ghidra=LIST[,flags=SWITCHES][,name=NAME]:
// the executable for its hash, size and code section (never copied) and the Ghidra list for its function starts.
func readProgram(spec string) (scaffold.Program, error) {
	parts := strings.Split(spec, ",")
	file := strings.TrimSpace(parts[0])
	if file == "" || strings.Contains(file, "=") {
		return scaffold.Program{}, fmt.Errorf("start with the executable's path")
	}
	kv := map[string]string{}
	known := map[string]bool{"title": true, "prefix": true, "compiler": true, "ghidra": true, "flags": true, "name": true}
	for _, part := range parts[1:] {
		if strings.TrimSpace(part) == "" {
			return scaffold.Program{}, fmt.Errorf("an empty part: remove the extra comma")
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		if !ok || !known[k] {
			return scaffold.Program{}, fmt.Errorf("%q: use title=, prefix=, compiler=, ghidra=, flags= or name=", part)
		}
		if _, twice := kv[k]; twice {
			return scaffold.Program{}, fmt.Errorf("%s= is given twice", k)
		}
		kv[k] = strings.TrimSpace(v)
	}
	for _, k := range []string{"title", "prefix", "compiler", "ghidra"} {
		if kv[k] == "" {
			return scaffold.Program{}, fmt.Errorf("%s= is needed", k)
		}
	}
	prof, ok := family.Lookup(kv["compiler"])
	if !ok {
		return scaffold.Program{}, fmt.Errorf("no compiler profile %q; known: %s", kv["compiler"],
			strings.Join(family.IDs(), ", "))
	}
	exe, err := os.ReadFile(file) //nolint:gosec // G304: the program the caller names
	if err != nil {
		return scaffold.Program{}, err
	}
	sum := sha256.Sum256(exe)
	p := scaffold.Program{Title: kv["title"], Prefix: kv["prefix"], Flags: kv["flags"], Profile: prof}
	if p.Target, err = scaffold.ReadTarget(file, hex.EncodeToString(sum[:])); err != nil {
		return scaffold.Program{}, err
	}
	if kv["name"] != "" {
		p.Target.Name = kv["name"]
	}
	list, err := os.ReadFile(kv["ghidra"]) //nolint:gosec // G304: the list the caller names
	if err != nil {
		return scaffold.Program{}, fmt.Errorf("read Ghidra list: %w", err)
	}
	if p.Ghidra, err = scaffold.ParseGhidra(list); err != nil {
		return scaffold.Program{}, fmt.Errorf("the Ghidra list %s: %w", kv["ghidra"], err)
	}
	return p, nil
}

// runRefresh writes the template's own files of a scaffolded project again, or with check reports those that differ.
func runRefresh(dir string, check bool, stdout, stderr io.Writer) int {
	changed, err := scaffold.Refresh(dir, check)
	if err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	switch {
	case check && len(changed) > 0:
		_, _ = fmt.Fprintf(stdout, "FAIL: %d of the template's files differ: %s; run scaffold --refresh %s\n", len(changed),
			strings.Join(changed, ", "), dir)
		return 1
	case check:
		_, _ = fmt.Fprintf(stdout, "PASS: the template's %d files are current\n", len(scaffold.Owned))
	default:
		_, _ = fmt.Fprintf(stdout, "scaffold: refreshed or removed %d files (the template has %d): %s\n", len(changed),
			len(scaffold.Owned), strings.Join(changed, ", "))
	}
	return 0
}
