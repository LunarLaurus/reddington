package main

import (
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the server's help: the server itself and the admin subcommands run on its own host.
func helpTable() cliargs.HelpTable {
	admin := func(name, usage, summary string) func(io.Writer) {
		return cliargs.Command("reddington-server "+usage, summary,
			func() { runAdmin([]string{name}, nil, io.Discard, io.Discard) })
	}
	return cliargs.HelpTable{
		Usage: cliargs.Command(
			"reddington-server [flags]\n       reddington-server approve CODE | deny CODE | connections | contributors | revoke ID",
			"The coordinator. \"reddington-server help <command>\" prints a command's flags.",
			func() { _, _ = resolveRun(nil, func(string) string { return "" }, nil) }),
		Commands: map[string]func(io.Writer){
			"approve":      admin("approve", "approve CODE [flags]", "Approve a waiting connection; asks you to type yes."),
			"deny":         admin("deny", "deny CODE [flags]", "Refuse a waiting connection."),
			"connections":  admin("connections", "connections [flags]", "List the waiting connections."),
			"contributors": admin("contributors", "contributors [flags]", "List the approved contributors."),
			"revoke":       admin("revoke", "revoke ID [flags]", "Revoke a contributor's key."),
		},
	}
}
