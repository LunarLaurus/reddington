package main

import (
	"context"
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the program's help.
func helpTable() cliargs.HelpTable {
	return cliargs.HelpTable{
		Usage: cliargs.Command("reddington-landing --batch DIR --release-tag TAG [--real] [flags]",
			"Land a batch of proven matches as a pull request. Without --real nothing is pushed.",
			func() {
				(&app{Lookup: func(string) string { return "" }}).run(context.Background(), nil, io.Discard, io.Discard)
			}),
	}
}
