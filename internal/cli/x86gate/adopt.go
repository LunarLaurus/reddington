package x86gate

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/csrc"
	"reddington/internal/foreign"
	"reddington/internal/settings"
)

// madeUp is where the addresses of names begin whose own is not known. No program lies there.
const madeUp = 0xe0000000

// runAdopt turns another project's decompiled C into sources that port and search take: one file for each function,
// with the declarations it needs from the project's header, and the names replaced by addresses. It finds out which
// function of the target each one is. It never compiles. A 16-bit program's exports are named from its .SYM file.
func runAdopt(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate adopt", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	from := set.String(settings.X86From)
	types := set.String(settings.X86Types)
	out := set.String(settings.X86Out)
	prefix := set.String(settings.ScaffoldPrefix)
	switches := set.List(settings.X86SwitchSets)
	compiler := set.String(settings.X86Compiler)
	learnFrom := set.List(settings.X86Learn)
	unknown := set.Bool(settings.X86DraftUnknown)
	symbols := set.String(settings.X86SymbolsFile)
	sources := set.String(settings.X86OpenSourceDir)
	headers := set.List(settings.X86SystemHeader)
	fail := func(err error) int { return usageError(stderr, "adopt: "+err.Error()) }
	if err := set.Parse(args); err != nil {
		return fail(err)
	}
	if *target != "" && gate.Segmented(*target) {
		if *symbols == "" || *from == "" || *out == "" || len(*switches) != 1 {
			return fail(fmt.Errorf("a 16-bit program needs --target, --symbols, --from, --out and one --flags"))
		}
		if _, err := os.Stat(*out); err == nil {
			return fail(fmt.Errorf("%s exists; each run writes a new folder", *out))
		}
		run := adoptNE{target: *target, symbols: *symbols, from: *from, sources: *sources, out: *out, flags: (*switches)[0],
			headers: *headers, learn: *learnFrom}
		if err := run.run(stdout); err != nil {
			return fail(err)
		}
		return 0
	}
	dialect := lift.DialectFor(*compiler)
	if *target == "" || *table == "" || *from == "" || *out == "" || len(*switches) != 1 {
		return fail(fmt.Errorf("needs --target, --table, --from, --out and one --flags"))
	}
	if _, err := os.Stat(*out); err == nil {
		return fail(fmt.Errorf("%s exists; each run writes a new folder", *out))
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return fail(err)
	}
	img, err := pe.Parse(data)
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return fail(err)
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return fail(fmt.Errorf("%s: %w", *table, err))
	}
	matched := map[uint32]bool{}
	name := *prefix
	if *list != "" {
		fns, err := gate.LoadFunctions(*list, "")
		if err != nil {
			return fail(err)
		}
		for _, f := range fns {
			matched[f.Address] = true
		}
		if name == "" {
			name = strings.TrimSuffix(commonPrefix(fns), "_")
		}
	}
	if name == "" {
		name = "fn"
	}
	// A decompiler's own export needs no header: each function's head declares it.
	var declared []byte
	if *types != "" {
		if declared, err = os.ReadFile(*types); err != nil {
			return fail(err)
		}
	}
	learned, err := learnedHeader(*learnFrom)
	if err != nil {
		return fail(err)
	}
	// What --types says comes last, so that it wins.
	header := foreign.NewHeader(learned + string(declared))
	header.Unknown = *unknown
	header.Family = dialect.Name
	mfc := false // known once the imports are read
	header.System = func(name string) bool {
		return windowsType(name) || mfc && mfcClasses[name] || dialect.Name == "borland" && borlandNames.FindString(name) == name
	}
	var refused strings.Builder
	refused.WriteString("file,reason\n")
	why := map[string]int{}
	refuse := func(file string, err error) {
		why[err.Error()]++
		fmt.Fprintf(&refused, "%s,%s\n", csvField(file), csvField(err.Error()))
	}
	var files []*foreign.File
	where := map[string]string{}
	err = filepath.WalkDir(*from, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".c" && filepath.Ext(path) != ".cpp" {
			return err
		}
		src, err := os.ReadFile(path) //nolint:gosec // G304: a file of the folder the caller names
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(*from, path)
		f, err := foreign.NewFile(string(src))
		if err == nil && where[f.Name] != "" {
			err = fmt.Errorf("the function has another file")
		}
		if err != nil {
			refuse(rel, err)
			return nil
		}
		where[f.Name] = rel
		files = append(files, f)
		return nil
	})
	if err != nil {
		return fail(err)
	}
	if len(files) == 0 {
		return fail(fmt.Errorf("no function in the .c files of %s", *from))
	}
	starts := make([]uint32, len(rows))
	size := map[uint32]int{}
	for i, r := range rows {
		starts[i], size[r.Address] = r.Address, r.Size
	}
	fast := fastcallSet((*switches)[0])
	starts, _ = draft.Functions(img, starts)
	prog := draft.NewProgram(img, starts, nil, fast)
	code := map[uint32]*draft.Facts{}
	for _, a := range starts {
		if f := prog.Facts(a); f != nil {
			code[a] = f
		}
	}
	functions, globals := header.Pairs(files, code)
	// A name made of an address, and an exported file named by one, need no other evidence.
	for _, f := range files {
		a, ok := foreign.OwnAddress(f.Name)
		if !ok {
			a, ok = foreign.FileAddress(strings.TrimSuffix(filepath.Base(where[f.Name]), filepath.Ext(where[f.Name])))
		}
		if ok {
			functions[f.Name] = a
			header.Declare(f)
		}
	}
	invented := map[string]uint32{}
	address := func(known map[string]uint32) func(string) uint32 {
		return func(n string) uint32 {
			if a, ok := known[n]; ok {
				return a
			}
			if a, ok := foreign.OwnAddress(n); ok {
				return a
			}
			if invented[n] == 0 {
				invented[n] = madeUp + uint32(len(invented))*0x1000 //nolint:gosec // G115: a count of names
			}
			return invented[n]
		}
	}
	names := foreign.Names{Function: address(functions), Global: address(globals)}
	if err := os.MkdirAll(filepath.Join(*out, "src"), 0o750); err != nil {
		return fail(err)
	}
	if learned != "" {
		if err := os.WriteFile(filepath.Join(*out, "learned.h"), []byte(learned), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
	}
	slots, err := img.Imports()
	if err != nil {
		return fail(err)
	}
	imports := importedNames(slots)
	mfc = usesMFC(slots) && dialect.Name == "msvc"
	if dialect.Name == "msvc" { // these names are MSVC's
		for name := range imports {
			header.Import(name)
		}
	}
	var open, all, said strings.Builder
	said.WriteString("name,address,kind,file\n")
	written, paired, still := 0, 0, 0
	sort.Slice(files, func(i, j int) bool { return names.Function(files[i].Name) < names.Function(files[j].Name) })
	for _, f := range files {
		at, known := functions[f.Name]
		if known {
			paired++
			fmt.Fprintf(&said, "%s,0x%08x,function,%s\n", f.Name, at, csvField(where[f.Name]))
		}
		file, err := header.Source(f, names)
		if err != nil {
			refuse(where[f.Name], err)
			continue
		}
		written++
		fn := gate.Function{Address: names.Function(f.Name), Size: max(size[at], 1), Flags: (*switches)[0]}
		file.Words = known && code[at] != nil && code[at].Words
		plain := file.String()
		take := known && !matched[at] && size[at] > 0
		if take {
			still++
		}
		var bytesInTarget []byte
		if known && size[at] > 0 {
			bytesInTarget, _ = img.ReadAt(at, size[at])
		}
		if f.Unwind && dialect.Name == "msvc" {
			fn.Flags += " /GX"
		}
		sources, flags := dialectSources(dialect, fn.Flags, bytesInTarget, withStructure([]*csrc.File{file}))
		fn.Flags = flags
		for i, src := range sources {
			asCame := src.raw == plain && src.ext == ".cpp" // a C source is another language, not the source as it came
			if i > 0 && !asCame && !take {
				continue // the port tries the source as it came and its best form
			}
			entry := fmt.Sprintf("%s_%08x", name, fn.Address)
			if i > 0 {
				entry += fmt.Sprintf("_%d", i)
			}
			srcPath := filepath.Join(*out, "src", entry+src.ext)
			head := sourceHeader(fn, "OPEN")
			if f.Approximated {
				head += foreign.ApproximatedMarker + " a value the decompiler had no source for is a variable nothing sets\n"
			}
			included := systemHeaders(src.text, imports, mfc)
			if dialect.Name == "borland" {
				included = borlandHeaders(included, src.text)
			}
			head += included
			if dialect.NoBool {
				head += boolFor(src.text)
			}
			text := []byte(head + src.text)
			err := os.WriteFile(srcPath, text, 0o644) //nolint:gosec // G306: a source
			if err != nil {
				return fail(err)
			}
			row := gate.FunctionRow(gate.Function{Name: entry, Symbol: fmt.Sprintf("fn_%08x", fn.Address),
				Source: "src/" + entry + src.ext, Address: fn.Address, Size: fn.Size, Flags: fn.Flags},
				gate.RowSymbol|gate.RowFlags)
			if i == 0 || asCame {
				all.WriteString(row)
			}
			if take {
				open.WriteString(row)
			}
		}
	}
	var gs []string
	for g := range globals {
		gs = append(gs, g)
	}
	sort.Strings(gs)
	for _, g := range gs {
		fmt.Fprintf(&said, "%s,0x%08x,global,\n", g, globals[g])
	}
	for file, text := range map[string]string{"functions.toml": open.String(), "all.toml": all.String(), "names.csv": said.String(), "refused.csv": refused.String()} {
		if err := os.WriteFile(filepath.Join(*out, file), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
	}
	reasons := make([]string, 0, len(why))
	for r := range why {
		reasons = append(reasons, r)
	}
	sort.Slice(reasons, func(i, j int) bool {
		if why[reasons[i]] != why[reasons[j]] {
			return why[reasons[i]] > why[reasons[j]]
		}
		return reasons[i] < reasons[j]
	})
	for _, r := range reasons[:min(len(reasons), 12)] {
		_, _ = fmt.Fprintf(stdout, "%6d  %s\n", why[r], r)
	}
	_, _ = fmt.Fprintf(stdout, "%d functions read, %d sources written, %d found in the target, %d of them open; %d globals found\n", len(files), written, paired, still, len(globals))
	return 0
}
