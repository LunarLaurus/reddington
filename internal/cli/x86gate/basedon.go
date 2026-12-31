package x86gate

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/similar"
	"reddington/internal/adapters/x86/twins"
	"reddington/internal/settings"
)

// runBasedon writes, for every program function the list does not hold, a draft made from the matched function closest
// to it: its source with the target's address and size, and each name of an address replaced by the one the target
// refers to where the two instructions line up. The drafts and their functions.toml are input for search.
func runBasedon(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate basedon", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	root := set.String(settings.X86Root)
	out := set.String(settings.X86Out)
	minScore := set.Int(settings.X86MinScore)
	symbols := set.String(settings.X86SymbolsFile)
	fail := func(err error) int { return usageError(stderr, "basedon: "+err.Error()) }
	if err := set.Parse(args); err != nil {
		return fail(err)
	}
	if err := inProgram(set); err != nil {
		return usageError(stderr, "basedon: "+err.Error())
	}
	if *target != "" && gate.Segmented(*target) {
		if *symbols == "" || *list == "" || *out == "" {
			return fail(fmt.Errorf("a 16-bit program needs --symbols, --functions and --out"))
		}
		data, err := os.ReadFile(*target)
		if err != nil {
			return fail(err)
		}
		if *root == "" {
			*root = "."
		}
		return basedon16(data, *symbols, *list, *root, *out, *minScore, stdout, stderr)
	}
	if *target == "" || *table == "" || *list == "" || *out == "" {
		return fail(fmt.Errorf("--target, --table, --functions and --out are required"))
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
		return fail(err)
	}
	fns, err := gate.LoadFunctions(*list, "")
	if err != nil {
		return fail(err)
	}
	donors := map[uint32]gate.Function{}
	var known, targets []similar.Func
	for _, f := range fns {
		if _, dup := donors[f.Address]; !dup {
			donors[f.Address] = f
			known = append(known, similar.Func{Address: f.Address, Size: f.Size})
		}
	}
	for _, r := range rows {
		if _, done := donors[r.Address]; !done {
			targets = append(targets, similar.Func{Address: r.Address, Size: r.Size})
		}
	}
	ranked, err := similar.Rank(targets, known, img.ReadAt, img.Contains, 3)
	if err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(filepath.Join(*out, "src"), 0o750); err != nil {
		return fail(err)
	}
	var functions, report strings.Builder
	report.WriteString("address,size,from,score,kept_names,file\n")
	written := 0
	for _, r := range ranked {
		for _, n := range r.Neighbours {
			if n.Score*100 < float64(*minScore) {
				break
			}
			donor := donors[n.Address]
			src, err := os.ReadFile(filepath.Join(*root, filepath.FromSlash(donor.Source))) //nolint:gosec // G304: a path from the project's own list
			if err != nil {
				return fail(err)
			}
			pairs, err := alignedAddresses(img, donor.Address, donor.Size, r.Address, r.Size)
			if err != nil {
				return fail(err)
			}
			text, kept, err := twins.Rebase(string(src), donor.Address, r.Address, r.Size, pairs)
			if err != nil {
				continue // the next neighbour may be written
			}
			text = strings.Replace(text, fmt.Sprintf("// 0x%08x MATCH", r.Address), fmt.Sprintf("// 0x%08x OPEN", r.Address), 1)
			name := candidateName(donor.Source, r.Address)
			// The function is often named after its file, as bc_<address>.
			text = strings.ReplaceAll(text, donor.Name, strings.TrimSuffix(name, filepath.Ext(name)))
			if place(filepath.Join(*out, "src", name), text) != "written" {
				break
			}
			symbol := strings.ReplaceAll(donor.Symbol, fmt.Sprintf("%08x", donor.Address), fmt.Sprintf("%08x", r.Address))
			functions.WriteString(gate.FunctionRow(gate.Function{Name: strings.TrimSuffix(name, filepath.Ext(name)),
				Symbol: symbol, Source: "src/" + name, Address: r.Address, Size: r.Size, Flags: donor.Flags},
				gate.RowSymbol|gate.RowFlags))
			fmt.Fprintf(&report, "0x%08x,%d,0x%08x,%.3f,%d,src/%s\n", r.Address, r.Size, donor.Address, n.Score, len(kept), name)
			written++
			break
		}
	}
	for name, text := range map[string]string{"functions.toml": functions.String(), "basedon.csv": report.String()} {
		if err := os.WriteFile(filepath.Join(*out, name), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d drafts written for %d functions\n", written, len(ranked))
	return 0
}

// alignedAddresses maps each address the donor refers to onto the one the target refers to in the instruction that
// lines up with it. The first pairing of an address wins.
func alignedAddresses(img *pe.Image, from uint32, fromSize int, to uint32, toSize int) (map[uint32]uint32, error) {
	type side struct {
		toks []string
		refs [][]twins.Ref // the addresses of each instruction
	}
	decode := func(va uint32, size int) (side, error) {
		code, err := img.ReadAt(va, size)
		if err != nil {
			return side{}, err
		}
		toks, ok := similar.Tokens(code, va, img.Contains)
		_, refs, masked := twins.Mask(code, va, img.Contains)
		if !ok || !masked {
			return side{}, nil
		}
		s := side{toks: toks, refs: make([][]twins.Ref, len(toks))}
		at := 0
		for i, t := range toks {
			for _, r := range refs {
				if r.Offset >= at && r.Offset < at+len(t) {
					s.refs[i] = append(s.refs[i], r)
				}
			}
			at += len(t)
		}
		return s, nil
	}
	a, err := decode(from, fromSize)
	if err != nil {
		return nil, err
	}
	b, err := decode(to, toSize)
	if err != nil {
		return nil, err
	}
	m := map[uint32]uint32{}
	aligned := similar.Aligned(a.toks, b.toks)
	for i := len(aligned) - 1; i >= 0; i-- { // front to back
		x, y := a.refs[aligned[i][0]], b.refs[aligned[i][1]]
		for k := 0; k < len(x) && k < len(y); k++ {
			if _, seen := m[x[k].Target]; !seen {
				m[x[k].Target] = y[k].Target
			}
		}
	}
	return m, nil
}
