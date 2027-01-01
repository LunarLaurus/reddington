package x86gate

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/dtor"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seedgen"
	"reddington/internal/adapters/x86/typeinfo"
	"reddington/internal/settings"
)

// perClass collects a repeated Class=text flag.
type perClass map[string]string

func (p perClass) String() string { return "" }

func (p perClass) Set(v string) error {
	class, text, ok := strings.Cut(v, "=")
	if !ok || class == "" {
		return fmt.Errorf("wants Class=text, not %q", v)
	}
	p[class] = text
	return nil
}

// heldClasses names the classes whose destructor the function calls or passes on: their declarations are compiled
// elsewhere, which is where a search starts.
func heldClasses(code []byte, va uint32, destructors map[uint32]string) map[string]bool {
	held := map[string]bool{}
	for i := 0; i+5 <= len(code); i++ {
		at := binary.LittleEndian.Uint32(code[i+1:])
		switch code[i] {
		case 0xe8:
			at += va + uint32(i) + 5
		case 0x68:
		default:
			continue
		}
		if name, ok := destructors[at]; ok && at != va {
			held[name] = true
		}
	}
	return held
}

// destructorClasses reads, from the symbols the records give, the classes that have a destructor, by its address.
// Templates are left out: their sources are not written yet.
func destructorClasses(symbols map[string]uint32) map[uint32]string {
	out := map[uint32]string{}
	for name, va := range symbols {
		if class, ok := strings.CutSuffix(name, "@$bdtr$qv"); ok && !strings.Contains(class, "%") {
			out[va] = strings.TrimPrefix(class, "@")
		}
	}
	return out
}

// destructorFlags is the switch set the sources are compiled with: the one --flags names, else the one the function list
// uses most.
func destructorFlags(given []string, fns []gate.Function) (string, error) {
	switch {
	case len(given) == 1:
		return given[0], nil
	case len(given) > 1:
		return "", fmt.Errorf("takes one --flags, not %d", len(given))
	}
	if sets := seedgen.CommonFlags(fns, 1); len(sets) == 1 && sets[0] != "" {
		return sets[0], nil
	}
	return "", fmt.Errorf("the function list names no switches: give --flags")
}

// runDestructors writes the destructor of every class the program's records give one, by searching how each class it is
// built from declared its own (see the dtor package). A function already in the list is left alone. The gate decides: a
// source goes to <out>/accepted only when Check says SAME, and the nearest other one to <out>/nearest.
func runDestructors(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate destructors", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	table := c.set.String(settings.X86Table)
	out := c.set.String(settings.X86Out)
	given := c.set.List(settings.X86SwitchSets)
	limit := fs.Int("forms", 200, "how many sets of declarations are tried for one destructor")
	only := fs.String("only", "", "search only these addresses, comma separated")
	bodies, declares := perClass{}, perClass{}
	fs.Var(bodies, "body", "Class=statements: what that class's destructor does (repeatable)")
	fs.Var(declares, "declare", "Class=declaration: a member declaration --body needs (repeatable)")
	fail := func(err error) int { return usageError(stderr, "destructors: "+err.Error()) }
	if err := parse(fs, args, c, namedFlag{"--out", out}, namedFlag{"--table", table}); err != nil {
		return fail(err)
	}
	*c.fromNames = true
	cfg, fns, err := c.load(stderr)
	if err != nil {
		return fail(err)
	}
	flags, err := destructorFlags(*given, fns)
	if err != nil {
		return fail(err)
	}
	data, err := os.ReadFile(cfg.Target)
	if err != nil {
		return fail(err)
	}
	img, err := pe.Parse(data)
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(*table) //nolint:gosec // G304: the table the caller names
	if err != nil {
		return fail(err)
	}
	rows, err := census.ReadTable(strings.NewReader(string(raw)))
	if err != nil {
		return fail(err)
	}
	sizes := map[uint32]int{}
	for _, r := range rows {
		sizes[r.Address] = r.Size
	}
	done := map[uint32]bool{}
	for _, f := range fns {
		done[f.Address] = true
	}

	records, tables, code := classRecords(img)
	declared, mapped := typeinfo.Declarations(img.ReadAt, records, tables, code)
	headers, err := readHeaders(*c.includeDirs)
	if err != nil {
		return fail(err)
	}
	back, err := enterWork(&cfg, *out, "accepted", "nearest")
	if err != nil {
		return fail(err)
	}
	defer back()
	if err := headers.copyHere(); err != nil {
		return fail(err)
	}
	if err := os.WriteFile("classes.toml", []byte(mapped), 0o600); err != nil {
		return fail(err)
	}
	records32, err := gate.LoadSymbols("classes.toml", "")
	if err != nil {
		return fail(err)
	}
	classes := destructorClasses(records32) // by destructor address
	for name, va := range cfg.Symbols {     // the caller's map wins
		records32[name] = va
	}
	cfg.Symbols = records32
	var wanted []uint32
	for va := range classes {
		if sizes[va] > 0 && !done[va] && (*only == "" || strings.Contains(*only, fmt.Sprintf("0x%08x", va))) {
			wanted = append(wanted, va)
		}
	}
	sort.Slice(wanted, func(i, j int) bool {
		if sizes[wanted[i]] != sizes[wanted[j]] {
			return sizes[wanted[i]] < sizes[wanted[j]]
		}
		return wanted[i] < wanted[j]
	})

	known := map[string]dtor.Known{}
	for name, text := range bodies {
		known[name] = dtor.Known{Statements: text, Declare: declares[name]}
	}
	d := dtor.Parse(declared)
	same := 0
	for _, va := range wanted {
		class := classes[va]
		names := d.Needs(class)
		if len(names) == 0 {
			continue
		}
		body, err := img.ReadAt(va, sizes[va])
		if err != nil {
			return fail(err)
		}
		source := func(state string, forms map[string]dtor.Form) string {
			return fmt.Sprintf("// 0x%08x %s flags=%s size=%d\n// symbol=@%s@$bdtr$qv\n%s\nextern %s* g_owned;\n\nvoid use()\n{\n    delete g_owned;\n}\n",
				va, state, flags, sizes[va], class, d.Write(class, forms, known), class)
		}
		cfg.Function = gate.Function{Name: fmt.Sprintf("ww_%08x", va), Symbol: "@" + class + "@$bdtr$qv", Source: "d.cpp",
			Address: va, Size: sizes[va], Flags: flags}
		res := dtor.Search(names, heldClasses(body, va, classes), known, *limit, func(forms map[string]dtor.Form) dtor.Score {
			if err := os.WriteFile("d.cpp", []byte(source("MATCH", forms)), 0o600); err != nil {
				return dtor.Score{Distance: 1 << 30, Reason: err.Error()}
			}
			v, err := gate.Check(context.Background(), cfg, runner)
			switch {
			case err != nil:
				return dtor.Score{Distance: 1 << 30, Reason: oneLine(err.Error())}
			case v.Same:
				return dtor.Score{Same: true, Reason: v.Reason}
			case v.Distance == nil:
				return dtor.Score{Distance: 1 << 29, Reason: v.Reason}
			}
			if v.Distance.Order+v.Distance.Size == 0 { // the function matches and a helper does not: the nearest of all
				return dtor.Score{Reason: v.Reason}
			}
			// of two that are as far off, the one whose first difference comes later is nearer
			late := 0
			if v.FirstDiff != nil {
				late = sizes[va] - *v.FirstDiff
			}
			return dtor.Score{Distance: (v.Distance.Order+v.Distance.Size)*(sizes[va]+1) + max(late, 0), Reason: v.Reason}
		})
		folder, state, word := "nearest", "OPEN", "DIFFERENT"
		if res.Score.Same {
			folder, state, word = "accepted", "MATCH", "SAME"
			same++
		}
		file := filepath.Join("..", folder, cfg.Function.Name+".cpp")
		if err := os.WriteFile(file, []byte(source(state, res.Forms)), 0o644); err != nil { //nolint:gosec // G306: a source
			return fail(err)
		}
		_, _ = fmt.Fprintf(stdout, "0x%08x %s %d %s %s; %d forms\n", va, class, sizes[va], word, res.Score.Reason, res.Tried)
	}
	_, _ = fmt.Fprintf(stdout, "%d destructors searched: %d SAME, %d still open\n", len(wanted), same, len(wanted)-same)
	return 0
}
