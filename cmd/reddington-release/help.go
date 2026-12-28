package main

import (
	"fmt"
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the program's help: the global usage and one text for each subcommand.
func helpTable() cliargs.HelpTable {
	command := func(name, summary string, run func([]string, io.Writer, io.Writer) int) func(io.Writer) {
		return cliargs.Command("reddington-release "+name+" [flags]", summary,
			func() { run(nil, io.Discard, io.Discard) })
	}
	return cliargs.HelpTable{
		Usage: func(w io.Writer) { _, _ = fmt.Fprintln(w, usage) },
		Commands: map[string]func(io.Writer){
			"keygen":    command("keygen", "Write a new key pair to two new owner-only files.", runKeygen),
			"sign":      command("sign", "Sign a release file with the release key.", runSign),
			"verify":    command("verify", "Verify a release file or a root-signed statement.", runVerify),
			"root-sign": command("root-sign", "Sign a key change, revocation or unblock with the root key.", runRootSign),
		},
	}
}
