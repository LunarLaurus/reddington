package main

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
	refresh := set.String(settings.X86Refresh)
	check := set.Bool(settings.X86Check)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "scaffold: "+err.Error())
	}
	if *refresh != "" {
		return runRefresh(*refresh, *check, stdout, stderr)
	}
	if *check {
		return usageError(stderr, "scaffold: --check goes with --refresh DIR: it compares the project's files with the template")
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
	return 0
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
		_, _ = fmt.Fprintf(stdout, "scaffold: refreshed %d of the template's %d files: %s\n", len(changed), len(scaffold.Owned),
			strings.Join(changed, ", "))
	}
	return 0
}
