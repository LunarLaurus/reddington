package x86gate

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/csrc"
	"reddington/internal/permute"
	"reddington/internal/settings"
)

// runUnjump writes each source again with fewer gotos, under its own leading comments. A file with nothing to take out is
// left alone. It compiles nothing: gate the files afterwards, for the compiler may lay the new spelling out otherwise.
func runUnjump(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate unjump", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	candidates := set.List(settings.X86Candidate)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "unjump: "+err.Error())
	}
	if len(*candidates) == 0 || flags.NArg() != 0 {
		return usageError(stderr, "unjump: --candidate is required: a source, or a folder of sources")
	}
	paths, err := sourcesOf(*candidates)
	if err != nil {
		return usageError(stderr, "unjump: "+err.Error())
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a source the caller names
		if err != nil {
			return usageError(stderr, "unjump: "+err.Error())
		}
		f, err := csrc.Parse(string(raw))
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "%s: not read: %v\n", path, err)
			continue
		}
		g := permute.Unjump(f)
		before, after := permute.Jumps(f), permute.Jumps(g)
		_, _ = fmt.Fprintf(stdout, "%s: %d goto to %d\n", path, before, after)
		if after >= before {
			continue
		}
		g.Lead = nil
		text, ok := splice(string(raw), g.String())
		if !ok {
			_, _ = fmt.Fprintf(stdout, "%s: left alone: the function's first line was not found\n", path)
			continue
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a source
			return usageError(stderr, "unjump: "+err.Error())
		}
	}
	return 0
}

// splice keeps the source as written up to the function's first line, so that the comments on its declarations stay, and
// takes the function from the new spelling.
func splice(raw, written string) (string, bool) {
	head := func(text string) int { // where the line in front of the last "{" alone on a line begins
		i := strings.LastIndex(text, "\n{\n")
		if i < 0 {
			return -1
		}
		return strings.LastIndex(text[:i], "\n") + 1
	}
	a, b := head(raw), head(written)
	if a < 0 || b < 0 {
		return "", false
	}
	return raw[:a] + written[b:], true
}
