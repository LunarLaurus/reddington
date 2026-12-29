package x86gate

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
	"reddington/internal/tools/functionlist"
	"reddington/internal/tools/headers"
)

// defaultSwitchSets are Borland switch sets that have been seen to matter, tried when the command line names none.
var defaultSwitchSets = []string{
	"-3 -r- -O1 -Ov", "-3 -r- -O2 -Os", "-r- -k- -O -Ov", "-4 -r- -O1 -Ov", "-3 -r- -O1", "-3 -r- -k- -Od", "-3 -r- -O2",
	"-3 -r-", "-3 -O1 -Ov", "-3", "-3 -r- -O1 -Ov -x-", "-3 -r- -O1 -Ov -xd-", "-3 -r- -O1 -Ov -xf",
}

// runSwitches says which switch sets make the compiler reproduce the functions of a probe file: a source in which each
// function stands under a header line that gives its address and size. Every function is checked under every set. Exit 0
// the first set reproduces them all, 1 it does not, 2 the check could not run, 3 bad arguments.
func runSwitches(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate switches", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	jobs := c.set.Int(settings.X86Jobs)
	if err := c.set.Parse(args); err != nil {
		return usageError(stderr, "switches: "+err.Error())
	}
	if fs.NArg() < 1 || *c.target == "" || *c.compilerDir == "" {
		return usageError(stderr, "switches: give --target, --compiler-dir, the probe file and, if wanted, switch sets")
	}
	source, sets := filepath.ToSlash(fs.Arg(0)), fs.Args()[1:]
	if len(sets) == 0 {
		sets = defaultSwitchSets
	}
	text, err := headers.ReadText(source)
	if err != nil {
		return usageError(stderr, "switches: "+err.Error())
	}
	var probes []*headers.Header
	for _, line := range headers.Lines(text) {
		if h := headers.Parse(line); h != nil && h.HasSize {
			probes = append(probes, h)
		}
	}
	if len(probes) == 0 {
		return usageError(stderr, "switches: no header line of the probe file gives a size")
	}
	// One list holds every function under every set: set by set, the functions in the file's order.
	var items []functionlist.Item
	for s, set := range sets {
		for _, h := range probes {
			items = append(items, functionlist.Item{Name: fmt.Sprintf("s%02d_%08x", s, h.VA), Source: source, VA: h.VA,
				Size: h.Size, Flags: set})
		}
	}
	dir, err := os.MkdirTemp("", "switches")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "switches: %v\n", err)
		return 2
	}
	defer func() { _ = os.RemoveAll(dir) }()
	listFile := filepath.Join(dir, "functions.toml")
	if err := os.WriteFile(listFile, []byte(functionlist.Build(items)), 0o600); err != nil {
		_, _ = fmt.Fprintf(stderr, "switches: %v\n", err)
		return 2
	}
	*c.functions, *c.functionsSHA = listFile, ""
	cfg, list, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, "switches: "+err.Error())
	}
	same := make([]bool, len(list))
	failed := make([]error, len(list))
	slots := make(chan struct{}, max(1, min(*jobs, gate.MaxJobs)))
	var wg sync.WaitGroup
	for i, fn := range list {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			one := cfg
			one.Function = fn
			v, err := gate.Check(context.Background(), one, runner)
			same[i], failed[i] = v.Same, err
		}()
	}
	wg.Wait()
	for _, err := range failed {
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "switches: %s\n", oneLine(err.Error()))
			return 2
		}
	}
	rows := make([]string, len(sets))
	first := false
	for s, set := range sets {
		cells := make([]string, len(probes))
		equal := 0
		for i := range probes {
			cells[i] = "    no"
			if same[s*len(probes)+i] {
				cells[i], equal = "    ok", equal+1
			}
		}
		if s == 0 {
			first = equal == len(probes)
		}
		rows[s] = fmt.Sprintf("  %-24s %d/%d  %s", set, equal, len(probes), strings.Join(cells, " "))
	}
	addresses := make([]string, len(probes))
	for i, h := range probes {
		addresses[i] = fmt.Sprintf("%6x", h.VA)
	}
	word := "FAIL"
	if first {
		word = "OK"
	}
	_, _ = fmt.Fprintf(stdout, "%s switches \"%s\"\n  %-24s      %s\n%s\n", word, sets[0], "", strings.Join(addresses, " "),
		strings.Join(rows, "\n"))
	if !first {
		return 1
	}
	return 0
}
