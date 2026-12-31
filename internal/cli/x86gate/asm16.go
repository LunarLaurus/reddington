package x86gate

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/asm16"
	"reddington/internal/adapters/x86/asmsrc"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/settings"
)

// runAsm16 writes a MASM source for each named function of a 16-bit program, for functions that were written by hand:
// the program's own instructions, with what they refer to as external names. The sources are not matches; the gate
// judges them with an assembler profile. A function runs to the next public of its segment, and one whose bytes show no
// sign of being written by hand is refused.
func runAsm16(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate asm16", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	symbols := set.String(settings.X86SymbolsFile)
	libs := set.List(settings.X86ImportLibs)
	out := set.String(settings.X86Out)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "asm16: "+err.Error())
	}
	names := flags.Args()
	if *target == "" || *symbols == "" || *out == "" || len(names) == 0 {
		return usageError(stderr, "asm16 needs --target, --symbols, --out and the names of functions")
	}
	fail := func(err error) int { return usageError(stderr, "asm16: "+err.Error()) }
	data, err := os.ReadFile(*target)
	if err != nil {
		return fail(err)
	}
	img, err := ne.Parse(data)
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(*symbols) //nolint:gosec // G304: the symbol file the operator names
	if err != nil {
		return fail(err)
	}
	syms, err := mapsym.Parse(raw)
	if err != nil {
		return fail(err)
	}
	imports := map[string]string{}
	if len(*libs) > 0 {
		known, err := gate.LoadImportLibs(*libs)
		if err != nil {
			return fail(err)
		}
		for name, imp := range known {
			imports[fmt.Sprintf("%s.%d", imp.Module, imp.Ordinal)] = name
		}
	}
	program := asm16.Program{DGroup: img.AutoData, Data: map[int]string{}, Code: map[int]map[int]string{}, Imports: imports}
	type place struct{ segment, offset int }
	places := map[string]place{}
	starts := map[int][]int{}
	for _, s := range syms {
		n, at := int(s.Segment), int(s.Offset)
		if n < 1 || n > len(img.Segments) {
			continue
		}
		if !img.Segments[n-1].Code {
			if n == img.AutoData {
				program.Data[at] = s.Name
			}
			continue
		}
		if program.Code[n] == nil {
			program.Code[n] = map[int]string{}
		}
		program.Code[n][at] = s.Name
		starts[n] = append(starts[n], at)
		places[strings.TrimPrefix(s.Name, "_")] = place{n, at}
	}
	for _, s := range starts {
		sort.Ints(s)
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return fail(err)
	}
	written, refused := 0, 0
	for _, name := range names {
		p, ok := places[name]
		if !ok {
			return fail(fmt.Errorf("the symbol file has no function %s", name))
		}
		seg := img.Segments[p.segment-1]
		end := len(seg.Data)
		if i := sort.SearchInts(starts[p.segment], p.offset+1); i < len(starts[p.segment]) {
			end = min(end, starts[p.segment][i])
		}
		if p.offset >= end {
			return fail(fmt.Errorf("%s has no bytes in the file", name))
		}
		program.Relocs = seg.Relocs
		source, size, err := asm16.Source(asm16.Function{Name: name, Segment: p.segment, Offset: p.offset,
			Code: seg.Data[p.offset:end]}, program)
		if err != nil {
			refused++
			_, _ = fmt.Fprintf(stdout, "%s\n", err)
			continue
		}
		// The source is read off the program, so the gate would call it SAME whatever wrote the function: only one whose
		// bytes show the hand is written.
		if len(asmsrc.Genuine(uint32(p.offset), seg.Data[p.offset:p.offset+size], 16)) == 0 { //nolint:gosec // G115: an offset
			refused++
			_, _ = fmt.Fprintf(stdout, "%s: its bytes show no sign of being written by hand; match it in C\n", name)
			continue
		}
		file := filepath.Join(*out, filepath.Base(name)+".asm")
		text := fmt.Sprintf("; %d:%04x OPEN flags=/Mx size=%d\n%s", p.segment, p.offset, size, source)
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a source file
			return fail(err)
		}
		written++
	}
	_, _ = fmt.Fprintf(stdout, "asm16: %d sources written, %d refused\n", written, refused)
	return 0
}
