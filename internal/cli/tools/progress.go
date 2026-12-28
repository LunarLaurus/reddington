package tools

import (
	"flag"
	"fmt"
	"io"

	"reddington/internal/settings"
	"reddington/internal/tools/progress"
)

const progressUsage = "usage: reddington-tools progress [--src src] [--ghidra FILE] [--library-start HEX] [--library-end HEX] [--tables DIR] [--prefix tl] [--main-line carve|union] [--status STATUS.md] [--json] [--output FILE] | --check"

// runProgress counts the matched functions from the header lines, checks STATUS.md and writes the public report. The exit is 0
// when every file is sound and, with --status or --check, the numbers in STATUS.md agree; 1 otherwise; 2 when --check found no
// function to check or an input could not be read.
func runProgress(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-tools progress", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	o := progress.Options{Root: root()}
	set.StringVar(&o.Src, settings.ToolsSrc)
	set.StringVar(&o.Ghidra, settings.ToolsGhidra)
	set.StringVar(&o.LibraryStart, settings.ToolsLibraryStart)
	set.StringVar(&o.LibraryEnd, settings.ToolsLibraryEnd)
	set.StringVar(&o.MainLine, settings.ToolsMainLine)
	set.StringVar(&o.Tables, settings.ToolsTables)
	set.StringVar(&o.Queue, settings.ToolsQueue)
	set.BoolVar(&o.Check, settings.ToolsCheck)
	set.StringVar(&o.Status, settings.ToolsStatus)
	set.BoolVar(&o.JSON, settings.ToolsJSON)
	set.StringVar(&o.Output, settings.ToolsOutput)
	set.StringVar(&o.Commit, settings.ToolsCommit)
	set.StringVar(&o.Generated, settings.ToolsGenerated)
	set.StringVar(&o.Prefix, settings.ToolsPrefix)
	if err := set.Parse(args); err != nil || flags.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "progress: bad arguments\n"+progressUsage)
		return 2
	}
	return progress.Run(o, stdout, stderr)
}
