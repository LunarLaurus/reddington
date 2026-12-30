package x86gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/twins"
	"reddington/internal/layout"
)

// twinSources are the matched functions the twin passes rewrite from, with the switches each was matched under, by
// source path. Every source path is absolute, so the passes can run from the output folder.
type twinSources struct {
	known []twins.Known
	flags map[string]string
}

// add joins the functions of a list whose sources are relative to root. read and contains are nil for the target's own.
func (t *twinSources) add(root string, fns []gate.Function, read twins.Reader, contains func(uint32) bool) error {
	if t.flags == nil {
		t.flags = map[string]string{}
	}
	for _, f := range fns {
		src, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(f.Source)))
		if err != nil {
			return err
		}
		t.known = append(t.known, twins.Known{Address: f.Address, Size: f.Size, Source: src, Read: read, Contains: contains})
		t.flags[src] = f.Flags
	}
	return nil
}

// addDonors reads each PROJECTDIR=TARGET and adds the project's matched functions.
func (t *twinSources) addDonors(specs []string) error {
	for _, spec := range specs {
		dir, target, ok := strings.Cut(spec, "=")
		if !ok || dir == "" || target == "" {
			return fmt.Errorf("--donor %q is not PROJECTDIR=TARGET", spec)
		}
		data, err := os.ReadFile(target) //nolint:gosec // G304: the target the caller names
		if err != nil {
			return err
		}
		img, err := pe.Parse(data)
		if err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
		fns, err := donorFunctions(dir)
		if err != nil {
			return err
		}
		if err := t.add(dir, fns, img.ReadAt, img.Contains); err != nil {
			return err
		}
	}
	return nil
}

// donorFunctions reads the matched functions of the project in dir: of every program that has a list, when its record has
// [[version]] entries. The sources of the lists are relative to dir.
func donorFunctions(dir string) ([]gate.Function, error) {
	record, _, err := layout.Load(dir)
	if err != nil {
		return nil, err
	}
	var all []gate.Function
	read := 0
	for _, u := range record.Units() {
		list := filepath.Join(dir, filepath.FromSlash(u.List("functions.toml")))
		if _, err := os.Stat(list); errors.Is(err, fs.ErrNotExist) && len(record.Versions) > 0 {
			continue // a program with nothing matched yet
		}
		fns, err := gate.LoadFunctions(list, "")
		if err != nil {
			return nil, err
		}
		all, read = append(all, fns...), read+1
	}
	if read == 0 {
		return nil, fmt.Errorf("%s holds no function list", dir)
	}
	return all, nil
}

// twinTargets reads the target and returns its image and the table's functions.
func twinTargets(target, table string) (*pe.Image, []census.Row, error) {
	data, err := os.ReadFile(target) //nolint:gosec // G304: the target the caller names
	if err != nil {
		return nil, nil, err
	}
	img, err := pe.Parse(data)
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(table) //nolint:gosec // G304: the table the caller names
	if err != nil {
		return nil, nil, err
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	return img, rows, err
}

// twinPasses rewrites matched sources onto the functions not yet taken whose code differs only in addresses, gates the
// candidates and keeps the SAME ones. A kept source can have twins of its own, so it passes again until a pass proposes
// nothing it has not tried. It runs inside the output folder; twinN/ holds pass N.
func twinPasses(cfg gate.Config, src twinSources, img *pe.Image, rows []census.Row, taken map[uint32]bool, prefix string,
	jobs int, runner gate.Runner, report *strings.Builder, stdout io.Writer,
) (int, error) {
	tried := map[string]bool{}
	total := 0
	for pass := 0; ; pass++ {
		var targets []twins.Target
		for _, r := range rows {
			if !taken[r.Address] {
				targets = append(targets, twins.Target{Address: r.Address, Size: r.Size})
			}
		}
		props, err := twins.Find(src.known, targets, img.ReadAt, img.Contains)
		if err != nil {
			return total, err
		}
		passDir := fmt.Sprintf("twin%d", pass)
		var list strings.Builder
		from := map[string]twins.Proposal{}
		for _, p := range props {
			// The first twin whose rewritten source has not been gated yet.
			for _, m := range p.Matches {
				raw, err := os.ReadFile(m.Known.Source)
				if err != nil {
					return total, err
				}
				text, err := twins.Rewrite(string(raw), m.Known.Address, p.To, p.Size, m.Pairs)
				flags := src.flags[m.Known.Source]
				if err != nil || tried[flags+"\x00"+text] {
					continue
				}
				tried[flags+"\x00"+text] = true
				if err := os.MkdirAll(passDir, 0o750); err != nil {
					return total, err
				}
				name := fmt.Sprintf("%s%08x", prefix, p.To)
				file := passDir + "/" + name + gate.SourceExt(m.Known.Source)
				if err := os.WriteFile(file, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a candidate source
					return total, err
				}
				list.WriteString(gate.FunctionRow(gate.Function{Name: name, Source: file, Address: p.To, Size: p.Size,
					Flags: flags}, gate.RowFlags))
				from[name] = p
				break
			}
		}
		if len(from) == 0 {
			return total, nil
		}
		fns, err := gate.ParseFunctions([]byte(list.String()))
		if err != nil {
			return total, err
		}
		results := gate.RunAll(context.Background(), cfg, fns, jobs, runner)
		kept := 0
		good := sameSources(results)
		for _, res := range results {
			p, own := from[res.Function.Name]
			if !own || !good[res.Function.Source] {
				continue
			}
			raw, err := os.ReadFile(res.Function.Source)
			if err != nil {
				return total, err
			}
			file := res.Function.Name + gate.SourceExt(res.Function.Source)
			accepted := filepath.Join("accepted", file)
			if err := os.WriteFile(accepted, raw, 0o644); err != nil { //nolint:gosec // G306: an accepted source
				return total, err
			}
			abs, err := filepath.Abs(accepted)
			if err != nil {
				return total, err
			}
			src.known = append(src.known, twins.Known{Address: p.To, Size: p.Size, Source: abs})
			src.flags[abs] = res.Function.Flags
			fmt.Fprintf(report, "0x%08x,%d,twin,,%s,%s\n", p.To, p.Size, csvField(res.Function.Flags), file)
			taken[p.To] = true
			kept++
		}
		total += kept
		_, _ = fmt.Fprintf(stdout, "twin pass %d: %d candidates: %s; kept %d\n", pass, len(from), summarize(results).line(), kept)
	}
}
