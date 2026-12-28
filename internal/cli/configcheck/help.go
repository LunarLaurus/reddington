package configcheck

import (
	"io"

	"reddington/internal/cliargs"
)

// helpTable is the program's help.
func helpTable() cliargs.HelpTable {
	return cliargs.HelpTable{
		Usage: cliargs.Command(
			Program+" [--allow-http] <path-to-config.toml>\n"+
				"       "+Program+" [--allow-http] project <checkout>",
			"Parse and validate a project's committed Reddington files and print project_id and config_hash.",
			func() { run(nil, io.Discard, io.Discard) }),
	}
}
