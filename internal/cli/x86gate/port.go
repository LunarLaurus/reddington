package x86gate

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/distance"
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/csrc"
	"reddington/internal/settings"
	"reddington/internal/tools/headers"
)

// spelledAddress is a name that a generated source gives a function or a global.
var spelledAddress = regexp.MustCompile(`\b(fn|g)_([0-9a-f]{8})\b`)

// runPort tries the sources of matched functions of other programs, or of another release of this one, on the functions of
// the table that the function list does not hold. Two programs that share a source file share its functions, with other
// addresses in them: the source is compiled, the functions with the same instructions are looked up, and the addresses
// there give the source its new names. The gate then judges the renamed source as it judges any other.
func runPort(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate port", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	table := c.pathFlag(settings.X86Table)
	out := c.pathFlag(settings.X86Out)
	solved := c.set.List(settings.X86Solved)
	c.solved = solved
	prefix := c.set.String(settings.ScaffoldPrefix)
	fail := func(err error) int { return usageError(stderr, "port: "+err.Error()) }
	if err := parse(fs, args, c, namedFlag{"--table", table}, namedFlag{"--out", out}); err != nil {
		return fail(err)
	}
	switch {
	case len(*solved) == 0:
		return fail(fmt.Errorf("--solved is required"))
	case len(*c.includeDirs) > 0:
		return fail(fmt.Errorf("a source that includes the project's headers is not supported"))
	case *c.maxMasked != 0:
		return fail(fmt.Errorf("only --max-masked 0 is kept"))
	}
	*c.fromNames = true
	cfg, matched, err := c.load(stderr)
	if err != nil {
		return fail(err)
	}
	name := *prefix
	if name == "" {
		name = strings.TrimSuffix(commonPrefix(matched), "_")
	}
	if !gate.ValidFunctionName(name + "_00000000") {
		return fail(fmt.Errorf("the name prefix %q is not made of letters, digits, '_', '-' and '.'", name))
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return fail(err)
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return fail(fmt.Errorf("%s: %w", *table, err))
	}
	type source struct {
		fn   gate.Function
		text string
	}
	var sources []source
	known := map[string]bool{} // the same source with other addresses needs one try
	for _, list := range *solved {
		fns, err := gate.LoadFunctions(list, "")
		if err != nil {
			return fail(err)
		}
		// The sources lie where the list says, from the folder that holds .reddington when the list lies in one.
		root := filepath.Dir(list)
		if i := strings.Index(filepath.ToSlash(list)+"/", ".reddington/"); i >= 0 {
			root = filepath.Join(filepath.FromSlash(filepath.ToSlash(list)[:i]), ".")
		}
		for _, fn := range fns {
			text, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(fn.Source))) //nolint:gosec // G304: a source of the list the caller names
			if errors.Is(err, os.ErrNotExist) {
				// A repository with more than one program may list sources from its root, so that they share headers.
				text, err = os.ReadFile(filepath.FromSlash(fn.Source)) //nolint:gosec // G304: a source of the list the caller names
			}
			if err != nil {
				return fail(err)
			}
			// A guessed name of the other program's function is its own: the port is named by its address.
			unnamed, err := headers.Unname(string(text))
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "port: %s skipped: %v\n", fn.Source, err)
				continue
			}
			if names, err := headers.Names(string(text)); err == nil {
				for _, n := range names {
					fn.Symbol = headers.ReplaceName(fn.Symbol, n.Name, headers.Placeholder(n.VA))
				}
			}
			f, err := csrc.Parse(unnamed)
			if err != nil {
				// The search and the port take the same sources; one the reader cannot read is named, not dropped in silence.
				_, _ = fmt.Fprintf(stderr, "port: %s skipped: %v\n", fn.Source, err)
				continue
			}
			f.Lead = nil
			shape := fn.Flags + "\n" + spelledAddress.ReplaceAllString(f.String(), "${1}_")
			if !known[shape] {
				known[shape] = true
				sources = append(sources, source{fn, f.String()})
			}
		}
	}
	back, err := enterWork(&cfg, *out, "accepted")
	if err != nil {
		return fail(err)
	}
	defer back()
	v, err := gate.NewVariants(cfg, runner)
	if err != nil {
		return fail(err)
	}
	addresses := make([]uint32, len(rows))
	for i, r := range rows {
		addresses[i] = r.Address
	}
	addresses, parts := draft.Functions(v.Image(), addresses)
	starts := map[uint32]bool{}
	for _, a := range addresses {
		starts[a] = true
	}
	start := func(a uint32) bool { return starts[a] }
	done := map[uint32]bool{}
	for _, f := range matched {
		done[f.Address] = true
	}
	like := map[string][]census.Row{}
	open := 0
	for _, r := range rows {
		if !done[r.Address] && !parts[r.Address] {
			open++
			k := distance.TargetCode(v.Image(), r.Address, start).Shape()
			like[k] = append(like[k], r)
		}
	}
	var report strings.Builder
	report.WriteString("address,size,verdict,flags,file,from\n")
	same, moved := 0, 0
	// A compiler that settles ties by what stands before the function gives copies of one source in one file different code, and
	// so shows in one run what the source can become.
	copies := 1
	if len(v.Contexts) > 0 {
		copies = min(v.Batch, 12)
	}
	for _, s := range sources {
		compiled, err := v.Compile(context.Background(), s.fn, probes(s.text, copies))
		if err != nil {
			return fail(err)
		}
		tried := map[uint32]bool{} // this source on the function there
		for _, one := range compiled {
			code := distance.ObjectCode(one.Function)
			for _, r := range like[code.Shape()] {
				if done[r.Address] || tried[r.Address] {
					continue
				}
				names, ok := v.Learn(one, r.Address, r.Size, start)
				if !ok {
					continue
				}
				names[s.fn.Address] = r.Address
				tried[r.Address] = true
				fn := gate.Function{Name: fmt.Sprintf("%s_%08x", name, r.Address), Symbol: fmt.Sprintf("fn_%08x", r.Address), Address: r.Address,
					Size: r.Size, Flags: s.fn.Flags}
				sets := v.Contexts // they settle ties; they do not make another instruction
				if (distance.Against{Code: code, Target: distance.TargetCode(v.Image(), r.Address, start)}).Distance() > tie {
					sets = nil
				}
				text := renamed(s.text, names)
				verdict, text, err := settle(cfg, fn, text, sets, runner)
				if err != nil {
					return fail(err)
				}
				word, state, note := "", "MATCH", ""
				switch {
				case verdict.Same && verdict.Masked == 0:
					word = "SAME"
					same++
				case verdict.Moved:
					word, state, note = "SAME-MOVED", "OPEN", movedNote
					moved++
				default:
					continue
				}
				done[r.Address] = true
				file := "accepted/" + fn.Name + gate.SourceExt(s.fn.Source)
				if err := os.WriteFile(filepath.Join("..", filepath.FromSlash(file)), []byte(sourceHeader(fn, state)+note+text), 0o644); err != nil { //nolint:gosec // G306: a source
					return fail(err)
				}
				_, _ = fmt.Fprintf(stdout, "%s 0x%08x %d %s %s; from %s\n", fn.Name, fn.Address, fn.Size, word, verdict.Reason, s.fn.Name)
				fmt.Fprintf(&report, "0x%08x,%d,%s,%s,%s,%s\n", fn.Address, fn.Size, word, csvField(fn.Flags), file, s.fn.Name)
			}
		}
	}
	if err := os.WriteFile(filepath.Join("..", "port.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return fail(err)
	}
	line := fmt.Sprintf("%d sources tried on %d functions: %d SAME", len(sources), open, same)
	if *c.movedBlocks {
		line += fmt.Sprintf(", %d SAME-MOVED", moved)
	}
	_, _ = fmt.Fprintln(stdout, line)
	return 0
}

// probes are n copies of a source with 0, 1, 2 and so on declarations in front, to be compiled in one file. They only show
// what the compiler can make of it; none is ever kept.
func probes(text string, n int) []string {
	out := make([]string, n)
	for i := range out {
		var b strings.Builder
		for k := range i {
			fmt.Fprintf(&b, "extern int probe%d;\n", k)
		}
		out[i] = b.String() + text
	}
	return out
}

// tie is the largest distance that the order of two loads or a pair of registers makes.
const tie = 3

// renamed gives the names of a source that spell an address the address they have in another program.
func renamed(text string, to map[uint32]uint32) string {
	return spelledAddress.ReplaceAllStringFunc(text, func(name string) string {
		i := strings.LastIndexByte(name, '_') + 1
		old, err := strconv.ParseUint(name[i:], 16, 32)
		if err != nil {
			return name
		}
		if a, ok := to[uint32(old)]; ok {
			return fmt.Sprintf("%s%08x", name[:i], a)
		}
		return name
	})
}
