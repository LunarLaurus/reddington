package main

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
	fast := false
	for _, f := range strings.Fields((*switches)[0]) {
		fast = fast || f == "/Gr" || f == "-Gr"
	}
	starts, parts := draft.Functions(img, starts)
	var options []draft.Option
	if strings.HasPrefix(*compiler, "borland-") {
		options = append(options, draft.StackThis())
	}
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
		if files[0].Packed() && !strings.Contains(flags, "/Zp") {
			flags += " /Zp1" // the source packed its structure; the drafts spell out every gap, so nothing else moves
		}
		texts := withStructure(files)
		if code, err := img.ReadAt(r.Address, int(r.Size)); err == nil {
			texts = withEndings(texts, *compiler, code)
			flags = withoutFrame(flags, *compiler, code)
		}
		flags = withIntrinsics(flags, *compiler, texts)
		for i, text := range texts {
			entry := fmt.Sprintf("%s_%08x", name, r.Address)
			if i > 0 {
				entry += fmt.Sprintf("_%d", i)
			}
			fn := gate.Function{Address: r.Address, Size: r.Size, Flags: flags}
			if err := os.WriteFile(filepath.Join(*out, "src", entry+".cpp"), []byte(sourceHeader(fn, "OPEN")+text), 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
			fmt.Fprintf(&fl, "[[function]]\nname = %q\nsymbol = \"fn_%08x\"\nsource = %q\naddress = \"0x%08x\"\nsize = %d\nflags = %q\n\n",
				entry, r.Address, "src/"+entry+".cpp", r.Address, r.Size, flags)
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

// withIntrinsics adds /Oi for a Microsoft C compiler when a draft calls the string functions: they were read out of
// string instructions, which that compiler writes only when told to.
func withIntrinsics(flags, compiler string, texts []string) string {
	if !strings.HasPrefix(compiler, "msc-") || strings.Contains(flags, "/Oi") || strings.Contains(flags, "/Ox") {
		return flags
	}
	for _, t := range texts {
		if strings.Contains(t, "#include <string.h>") {
			return flags + " /Oi"
		}
	}
	return flags
}

// withEndings adds to the drafts of code that holds a jump to the next instruction the same sources with dead code behind
// their returns, which is how a compiler with that habit writes such a jump. The search takes the nearest of all.
func withEndings(texts []string, compiler string, code []byte) []string {
	dialect := lift.DialectFor(compiler)
	if !dialect.DeadJump || !bytes.Contains(code, []byte{0xeb, 0x00}) {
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

// withoutFrame adds -k- for Borland when the code does not begin by making a frame (push ebp or enter): by default that
// compiler makes one in every function, so only a file built without them can hold such a function.
func withoutFrame(flags, compiler string, code []byte) string {
	if !strings.HasPrefix(compiler, "borland-") || len(code) == 0 || code[0] == 0x55 || code[0] == 0xc8 ||
		strings.Contains(flags, "-k-") {
		return flags
	}
	return flags + " -k-"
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
