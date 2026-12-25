package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/settings"
	"reddington/internal/tools/functionlist"
)

const functionListUsage = "usage: reddington-tools function-list (--write | --check | --sha256) [--src src] [--out .reddington/functions.toml] [--prefix tl] [--symbol source|multi]"

// runFunctionList writes or checks .reddington/functions.toml from the header lines of the sources. The exit is 0 when it
// wrote or the list is current, 1 when a header cannot be listed or the list is out of date, 2 for bad arguments.
func runFunctionList(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-tools function-list", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	write := set.Bool(settings.ToolsWrite)
	check := set.Bool(settings.ToolsCheck)
	sum := set.Bool(settings.ToolsSHA256)
	src := set.String(settings.ToolsSrc)
	out := set.String(settings.ToolsOut)
	prefix := set.String(settings.ToolsPrefix)
	symbol := set.String(settings.ToolsSymbol)
	if err := set.Parse(args); err != nil || flags.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "function-list: bad arguments\n"+functionListUsage)
		return 2
	}
	modes := 0
	for _, on := range []bool{*write, *check, *sum} {
		if on {
			modes++
		}
	}
	if modes != 1 {
		_, _ = fmt.Fprintln(stderr, "function-list: give exactly one of --write, --check and --sha256\n"+functionListUsage)
		return 2
	}
	top := root()
	if *src == "" {
		*src = filepath.Join(top, "src")
	}
	if *out == "" {
		*out = filepath.Join(top, ".reddington", "functions.toml")
	}
	if *sum {
		data, err := os.ReadFile(*out) //nolint:gosec // G304: the project's list
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "function-list: "+err.Error())
			return 2
		}
		_, _ = fmt.Fprintln(stdout, functionlist.SHA256(data))
		return 0
	}
	rule := functionlist.SymbolRule(*symbol)
	if rule != functionlist.SymbolIfInSource && rule != functionlist.SymbolUnlessMissingFromMulti {
		_, _ = fmt.Fprintf(stderr, "function-list: --symbol is source or multi, not %q\n", *symbol)
		return 2
	}
	if *prefix == "" {
		p, err := recordedPrefix(top)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "function-list: "+err.Error())
			return 2
		}
		*prefix = p
	}
	items, err := functionlist.Collect(*src, *prefix, rule)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "function-list: "+err.Error())
		if functionlist.IsError(err) {
			return 1
		}
		return 2
	}
	text := functionlist.Build(items)
	name := filepath.Base(*out)
	if *write {
		if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil { //nolint:gosec // G301: a folder of the project
			_, _ = fmt.Fprintln(stderr, "function-list: "+err.Error())
			return 2
		}
		if err := os.WriteFile(*out, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a file to commit
			_, _ = fmt.Fprintln(stderr, "function-list: "+err.Error())
			return 2
		}
		_, _ = fmt.Fprintf(stdout, "wrote %s: %d functions\n", name, functionlist.Count(text))
		return 0
	}
	current := ""
	if data, err := os.ReadFile(*out); err == nil { //nolint:gosec // G304: the project's list
		// A line end of any form reads as a newline, as the script read the file.
		current = strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	} else if !errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintln(stderr, "function-list: "+err.Error())
		return 2
	}
	if current != text {
		_, _ = fmt.Fprintf(stderr, "function-list: %s is out of date; run reddington-tools function-list --write\n", *out)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "%s is current (%d functions)\n", name, functionlist.Count(text))
	return 0
}

// recordedPrefix reads the project's file prefix from .reddington/scaffold.toml.
func recordedPrefix(top string) (string, error) {
	data, err := os.ReadFile(filepath.Join(top, ".reddington", "scaffold.toml")) //nolint:gosec // G304: the project's record
	if err != nil {
		return "", errors.New("no --prefix, and no .reddington/scaffold.toml to read it from")
	}
	var rec struct {
		Prefix string `toml:"prefix"`
	}
	if err := toml.Unmarshal(data, &rec); err != nil || rec.Prefix == "" {
		return "", errors.New("no --prefix, and .reddington/scaffold.toml has no prefix")
	}
	return rec.Prefix, nil
}
