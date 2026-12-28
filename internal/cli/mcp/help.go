package mcp

import (
	"context"
	"flag"
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the bridge's help: the bridge itself and its connect subcommand.
func helpTable() cliargs.HelpTable {
	return cliargs.HelpTable{
		Usage: cliargs.Command(Program+" [flags]\n       "+Program+" connect [flags]",
			"The stdio MCP bridge for agents (newline-delimited JSON-RPC 2.0 on stdin and stdout).\n"+
				"\""+Program+" help connect\" prints the flags of connect.",
			func() {
				fs := flag.NewFlagSet(Program, flag.ContinueOnError)
				_ = bindBackendOptions(fs, func(string) string { return "" }).parse(nil)
			}),
		Commands: map[string]func(io.Writer){
			"connect": cliargs.Command(Program+" connect [flags]",
				"Ask the server for a contributor identity and wait for the operator's approval.",
				func() { runConnect(context.Background(), nil, io.Discard, io.Discard, nil) }),
		},
	}
}
