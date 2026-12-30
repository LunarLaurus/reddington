package x86gate

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/adapters/x86/ehparent"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/csrc"
	"reddington/internal/permute"
	"reddington/internal/settings"
)

// runDraft writes first sources for the functions of a table that the function list does not hold, read from the
// target's machine code, and a function list of them that search takes. It never compiles.
func runDraft(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate draft", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	out := set.String(settings.X86Out)
	prefix := set.String(settings.ScaffoldPrefix)
	switches := set.List(settings.X86SwitchSets)
	compiler := set.String(settings.X86Compiler)
	learnFrom := set.List(settings.X86Learn)
	fail := func(err error) int { return usageError(stderr, "draft: "+err.Error()) }
	if err := set.Parse(args); err != nil {
		return fail(err)
	}
	if *target == "" || *table == "" || *out == "" || len(*switches) != 1 {
		return fail(fmt.Errorf("needs --target, --table, --out and one --flags"))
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
	slots, err := img.Imports()
	if err != nil {
		return fail(err)
	}
	for at, full := range slots { // "MSVCRT.dll!malloc"
		if i := strings.IndexByte(full, '!'); i >= 0 {
			slots[at] = full[i+1:]
		}
	}
	starts := make([]uint32, len(rows))
	for i, r := range rows {
		starts[i] = r.Address
	}
	fast := fastcallSet((*switches)[0])
	owners := make([]ehparent.Func, len(rows))
	for i, r := range rows {
		owners[i] = ehparent.Func{Address: r.Address, Size: r.Size}
	}
	parents := ehparent.Find(img, starts, owners) // the unwind funclets, from the program's exception data
	starts, parts := draft.Functions(img, starts)
	dialect := lift.DialectFor(*compiler)
	if *compiler == "" {
		_, _ = fmt.Fprintln(stderr, "draft: no --compiler, so the drafts are in the generic dialect; name it, for example --compiler borland-4.52")
	}
	var options []draft.Option
	if dialect.StackThis {
		options = append(options, draft.StackThis())
	}
	known, err := declaredCalls(*learnFrom)
	if err != nil {
		return fail(err)
	}
	options = append(options, draft.Declared(known))
	prog := draft.NewProgram(img, starts, slots, fast, options...)
	if err := os.MkdirAll(filepath.Join(*out, "src"), 0o750); err != nil {
		return fail(err)
	}
	var fl, refused strings.Builder
	refused.WriteString("address,size,reason\n")
	why := map[string]int{}
	drafted, asked, rough := 0, 0, 0
	for _, r := range rows {
		if matched[r.Address] {
			continue
		}
		if parent, ok := parents[r.Address]; ok {
			// The compiler writes a funclet as part of the function it cleans up after: no source of its own compiles to it.
			fmt.Fprintf(&refused, "0x%08x,%d,an unwind funclet of 0x%08x\n", r.Address, r.Size, parent)
			continue
		}
		if parts[r.Address] {
			fmt.Fprintf(&refused, "0x%08x,%d,a block of another function\n", r.Address, r.Size)
			continue
		}
		asked++
		files, err := prog.Draft(r.Address)
		if err != nil {
			why[err.Error()]++
			fmt.Fprintf(&refused, "0x%08x,%d,%s\n", r.Address, r.Size, csvField(err.Error()))
			if len(files) == 0 {
				continue
			}
			rough++
		}
		drafted++
		flags := (*switches)[0]
		if files[0].Packed() {
			flags = packingSwitch(dialect, flags)
		}
		var code []byte
		if read, err := img.ReadAt(r.Address, int(r.Size)); err == nil {
			code = read
		}
		sources, flags := dialectSources(dialect, flags, code, withStructure(files))
		for i, src := range sources {
			entry := fmt.Sprintf("%s_%08x", name, r.Address)
			if i > 0 {
				entry += fmt.Sprintf("_%d", i)
			}
			file := "src/" + entry + src.ext
			fn := gate.Function{Address: r.Address, Size: r.Size, Flags: flags}
			if err := os.WriteFile(filepath.Join(*out, filepath.FromSlash(file)), []byte(sourceHeader(fn, "OPEN")+src.text), 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
			fl.WriteString(gate.FunctionRow(gate.Function{Name: entry, Symbol: fmt.Sprintf("fn_%08x", r.Address),
				Source: file, Address: r.Address, Size: r.Size, Flags: flags}, gate.RowSymbol|gate.RowFlags))
		}
	}
	for file, text := range map[string]string{"functions.toml": fl.String(), "refused.csv": refused.String()} {
		if err := os.WriteFile(filepath.Join(*out, file), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d of %d functions drafted\n", drafted, asked)
	if rough > 0 {
		_, _ = fmt.Fprintf(stdout, "%d of them roughly, with a variable that nothing sets where the code was not understood\n", rough)
	}
	if len(parts) > 0 {
		_, _ = fmt.Fprintf(stdout, "%d addresses of the table are blocks of other functions\n", len(parts))
	}
	reasons := make([]string, 0, len(why))
	for w := range why {
		reasons = append(reasons, w)
	}
	sort.Slice(reasons, func(i, j int) bool {
		if why[reasons[i]] != why[reasons[j]] {
			return why[reasons[i]] > why[reasons[j]]
		}
		return reasons[i] < reasons[j]
	})
	for _, w := range reasons {
		_, _ = fmt.Fprintf(stdout, "%6d  %s\n", why[w], w)
	}
	return 0
}

// fastcallSet reports whether a set of switches makes the compiler pass arguments in registers, which the reading of
// the code has to know. Only the Microsoft switch is known: /Gr, or -Gr as the same switch is spelled with a dash. The
// register convention of Borland's compiler is not scanned for, so a Borland set is never fast here.
func fastcallSet(set string) bool {
	for _, f := range strings.Fields(set) {
		if f == "/Gr" || f == "-Gr" {
			return true
		}
	}
	return false
}

// draftSource is one spelling of a draft and the extension that says which language it is. raw is the text it was
// spelled from, which is the text itself for a C source.
type draftSource struct{ text, ext, raw string }

// dialectSources is the sources a compiler is offered for the drafts texts of one function, and the switches to build
// them with: the texts, and the same with the endings the compiler's habits give a jump to the next instruction,
// spelled as the compiler's dialect spells them, then each also as C for a compiler that builds C and C++ differently.
// code is the function's bytes in the target, nil when they are not known, and flags are the switches it starts from.
func dialectSources(dialect lift.Dialect, flags string, code []byte, texts []string) ([]draftSource, string) {
	if code != nil {
		texts = withEndings(texts, dialect, code)
		flags = withoutFrame(flags, dialect, code)
	}
	flags = withIntrinsics(flags, dialect, texts)
	var sources []draftSource
	for _, text := range texts {
		sources = append(sources, draftSource{dialect.Spell(text), ".cpp", text})
	}
	if dialect.AlsoC {
		for _, text := range texts {
			if c, ok := lift.AsC(text); ok {
				sources = append(sources, draftSource{c, ".c", c})
			}
		}
	}
	return sources, flags
}

// withIntrinsics adds the compiler's switch for them when a draft calls the string functions: they were read out of
// string instructions, which such a compiler writes only when told to.
func withIntrinsics(flags string, dialect lift.Dialect, texts []string) string {
	oi := dialect.Intrinsics
	if oi == "" || strings.Contains(flags, oi) || strings.Contains(flags, "/Ox") {
		return flags
	}
	for _, t := range texts {
		if strings.Contains(t, "#include <string.h>") {
			return flags + " " + oi
		}
	}
	return flags
}

// withEndings adds to the drafts of code that holds a jump to the next instruction the same sources with dead code
// behind their returns, which is how a compiler with that habit writes such a jump. The search takes the nearest of
// all.
func withEndings(texts []string, dialect lift.Dialect, code []byte) []string {
	if !dialect.DeadJumpIn(code) {
		return texts
	}
	seen := map[string]bool{}
	for _, t := range texts {
		seen[t] = true
	}
	for _, t := range texts {
		for _, e := range dialect.Endings(t) {
			if !seen[e] {
				seen[e] = true
				texts = append(texts, e)
			}
		}
	}
	return texts
}

// withoutFrame adds the compiler's frameless switch (Borland's -k-) when the code does not begin by making a frame
// (push ebp or enter): by default that compiler makes one in every function, so only a file built without them can
// hold such a function.
func withoutFrame(flags string, dialect lift.Dialect, code []byte) string {
	frameless := dialect.Frameless
	if frameless == "" || len(code) == 0 || code[0] == 0x55 || code[0] == 0xc8 || strings.Contains(flags, frameless) {
		return flags
	}
	return flags + " " + frameless
}

// withStructure adds to each draft, which is made of labels and gotos, the same one with its ifs and loops.
func withStructure(files []*csrc.File) []string {
	var out []string
	seen := map[string]bool{}
	type ways struct{ plain, oneWay *csrc.File }
	done := make([]ways, len(files))
	for i, f := range files {
		done[i] = ways{permute.Structure(f), permute.OneWayOut(f)}
	}
	for n, form := range []func(i int) *csrc.File{
		func(i int) *csrc.File { return permute.Loops(done[i].plain) },
		func(i int) *csrc.File { return permute.Loops(done[i].oneWay) },
		func(i int) *csrc.File { return permute.Habits(done[i].plain) },
		func(i int) *csrc.File { return permute.Habits(done[i].oneWay) },
		func(i int) *csrc.File { return done[i].plain },
		func(i int) *csrc.File { return permute.Habits(permute.InOrder(files[i])) },
		func(i int) *csrc.File { return permute.InOrder(files[i]) },
		func(i int) *csrc.File { return permute.InOrderJoined(files[i]) },
		func(i int) *csrc.File { return files[i] },
	} {
		for i := range files {
			made := form(i)
			if made.Words {
				if b := permute.Boxed(made); b != nil && !seen[b.String()] {
					seen[b.String()] = true
					out = append(out, b.String())
				}
			}
			if n < 2 {
				if k := permute.Keeping(made); k != nil && !seen[k.String()] {
					seen[k.String()] = true
					out = append(out, k.String())
				}
			}
			if t := made.String(); !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// packingSwitch adds what a packed structure needs. The drafts spell out every gap, so nothing else moves. Borland packs by
// bytes unless told otherwise.
func packingSwitch(dialect lift.Dialect, flags string) string {
	if strings.HasPrefix(dialect.Name, "borland") || strings.Contains(flags, "/Zp") {
		return flags
	}
	return flags + " /Zp1"
}
