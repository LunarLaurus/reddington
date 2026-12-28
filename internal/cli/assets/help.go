package assets

import (
	"context"
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the program's help. It has one command, install.
func helpTable() cliargs.HelpTable {
	install := cliargs.Command(Program+" install -manifest FILE -dest DIR [-only NAME]",
		"Download the assets of a manifest, check size and SHA-256, store and unpack them.",
		func() { (&app{}).runContext(context.Background(), []string{"install"}, io.Discard, io.Discard) })
	return cliargs.HelpTable{Usage: install, Commands: map[string]func(io.Writer){"install": install}}
}
