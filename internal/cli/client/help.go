package client

import (
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the client's help. It has no subcommands.
func helpTable() cliargs.HelpTable {
	return cliargs.HelpTable{
		Usage: cliargs.Command(Program+" [flags]",
			"Set up a project's pinned assets, check your copy of the target and serve the local status page.",
			func() { _, _ = parseOptionsEnv(nil, io.Discard, func(string) string { return "" }) }),
	}
}

// Help prints the client's usage and flags.
func Help(w io.Writer) { helpTable().Usage(w) }
