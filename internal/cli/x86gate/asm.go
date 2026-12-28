package x86gate

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/asmsrc"
	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/settings"
)

// runAsm finds the functions of a table that look written in assembly, and writes a MASM386 source for each, with a
// function list of them that regress takes. The function list given, of matches from C or C++, teaches it what the
// compiler writes. It never assembles.
func runAsm(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate asm", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	out := set.String(settings.X86Out)
	fail := func(err error) int { return usageError(stderr, "asm: "+err.Error()) }
	if err := set.Parse(args); err != nil {
		return fail(err)
	}
	if *target == "" || *table == "" || *out == "" {
		return fail(fmt.Errorf("needs --target, --table and --out"))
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
	habits := asmsrc.NewHabits()
	matched := map[uint32]bool{}
	var known []gate.Function
	if *list != "" {
		if known, err = gate.LoadFunctions(*list, ""); err != nil {
			return fail(err)
		}
	}
	for _, f := range known {
		if code, err := img.ReadAt(f.Address, f.Size); err == nil && !strings.HasSuffix(strings.ToLower(f.Source), ".asm") {
			matched[f.Address] = true
			habits.Learn(f.Address, code)
		}
	}
	starts := make([]uint32, len(rows))
	for i, r := range rows {
		starts[i] = r.Address
	}
	_, parts := draft.Functions(img, starts)
	lo, hi := img.CodeRange()
	isAddress := func(a uint32) bool { return a >= lo && a < hi || a >= hi && img.Contains(a) }
	if err := os.MkdirAll(filepath.Join(*out, "src"), 0o750); err != nil {
		return fail(err)
	}
	var fl, report strings.Builder
	report.WriteString("address,size,reasons,source\n")
	found, wrote, flaggedMatched := 0, 0, 0
	done := map[uint32]bool{}
	for i, r := range rows {
		code, err := img.ReadAt(r.Address, r.Size)
		if err != nil || parts[r.Address] {
			continue
		}
		why := habits.Classify(r.Address, code)
		if len(why) == 0 {
			continue
		}
		if matched[r.Address] {
			flaggedMatched++
			continue
		}
		found++
		note := "written"
		if done[r.Address] {
			note = "written with a neighbour"
		} else if text, members, err := module(img, rows, i, isAddress); err != nil {
			note = err.Error()
		} else {
			name := fmt.Sprintf("asm_%08x", members[0].Address)
			if err := os.WriteFile(filepath.Join(*out, "src", name+".asm"), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
			for _, m := range members {
				if matched[m.Address] || done[m.Address] {
					continue
				}
				done[m.Address] = true
				wrote++
				fl.WriteString(gate.FunctionRow(gate.Function{Name: fmt.Sprintf("asm_%08x", m.Address),
					Symbol: fmt.Sprintf("fn_%08x", m.Address), Source: "src/" + name + ".asm", Address: m.Address,
					Size: m.Size},
					gate.RowSymbol))
			}
		}
		fmt.Fprintf(&report, "0x%08x,%d,%s,%s\n", r.Address, r.Size, csvField(strings.Join(why, "; ")), csvField(note))
	}
	for file, text := range map[string]string{"functions.toml": fl.String(), "asm.csv": report.String()} {
		if err := os.WriteFile(filepath.Join(*out, file), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d functions look hand written, %d sources written, %d matched functions also flagged\n",
		found, wrote, flaggedMatched)
	return 0
}

// moduleLimit bounds how many functions of the table one source may hold.
const moduleLimit = 24

// moduleGap bounds the bytes between two rows of the table that one module may span: code the table does not list.
const moduleGap = 128

// module writes the source holding rows[i]. Where its code jumps short into a neighbour, the neighbours up to that one
// join the module, for as long as they follow one another. rows are in address order.
func module(img *pe.Image, rows []census.Row, i int, isAddress func(uint32) bool) (string, []census.Row, error) {
	first, last := i, i
	for {
		start, end := rows[first].Address, rows[last].Address+uint32(rows[last].Size) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
		code, err := img.ReadAt(start, int(end-start))
		if err != nil {
			return "", nil, err
		}
		var more []uint32
		for k := first + 1; k <= last; k++ {
			// Code between two rows of the table is a procedure of its own, so that the one before it keeps its size.
			if after := rows[k-1].Address + uint32(rows[k-1].Size); after < rows[k].Address { //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
				more = append(more, after)
			}
			more = append(more, rows[k].Address)
		}
		text, err := asmsrc.Source(start, code, isAddress, more...)
		var out *asmsrc.Outside
		if !errors.As(err, &out) {
			return text, rows[first : last+1], err
		}
		switch {
		case out.To >= end && last+1 < len(rows) && rows[last+1].Address-end <= moduleGap:
			last++
		case out.To < start && first > 0 && start-(rows[first-1].Address+uint32(rows[first-1].Size)) <= moduleGap: //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
			first--
		default:
			return "", nil, err
		}
		if last-first >= moduleLimit {
			return "", nil, err
		}
	}
}
