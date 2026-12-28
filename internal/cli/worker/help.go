package worker

import (
	"context"
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the program's help: the global usage and one text for each subcommand.
func helpTable() cliargs.HelpTable {
	ctx := context.Background()
	noEnv := func(string) string { return "" }
	return cliargs.HelpTable{
		Usage: cliargs.Command(Program+" [flags]\n       "+Program+" connect|preflight|keygen|manifest [flags]",
			"Lease one function or shard, generate, score, sign and submit.\n"+
				"\""+Program+" help <command>\" prints a command's flags.",
			func() { _, _ = parseOptionsEnv(nil, io.Discard, noEnv) }),
		Commands: map[string]func(io.Writer){
			"connect": cliargs.Command(Program+" connect [flags]",
				"Ask the server for a contributor identity and wait for the operator's approval.",
				func() { runConnect(ctx, nil, io.Discard, io.Discard, nil, noEnv) }),
			"preflight": cliargs.Command(Program+" preflight [flags]",
				"Start-up check: exit 64 when a contributor key is required and missing.",
				func() { runPreflight(ctx, nil, io.Discard, io.Discard, nil, noEnv, nil) }),
			"keygen": cliargs.Command(Program+" keygen --seed-file FILE",
				"Write a new submission seed to a file and print its public key.",
				func() { runKeygen(nil, io.Discard, io.Discard, noEnv) }),
			"manifest": cliargs.Command(Program+" manifest [flags]",
				"Fetch and verify the coordinator's signed manifest and print the run data.",
				func() { runManifest(ctx, nil, io.Discard, io.Discard, noEnv, nil) }),
		},
	}
}
