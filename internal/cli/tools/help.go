package tools

import (
	"fmt"
	"io"
	"strings"

	"reddington/internal/cliargs"
)

// helpTable is the program's help: the global usage and one text for each subcommand.
func helpTable() cliargs.HelpTable {
	command := func(name, summary string, run func([]string, io.Writer, io.Writer) int) func(io.Writer) {
		return cliargs.Command(Program+" "+name+" [flags]", summary,
			func() { run(nil, io.Discard, io.Discard) })
	}
	return cliargs.HelpTable{
		Usage: func(w io.Writer) { _, _ = fmt.Fprintln(w, globalHelp()) },
		Commands: map[string]func(io.Writer){
			"function-list": command("function-list", "Write or check the list of functions, from the source headers.",
				runFunctionList),
			"link-order": command("link-order", "Write or check link.order, the source modules in address order.", runLinkOrder),
			"next": cliargs.Command(Program+" next check | list [N] | claim ADDRESS NAME | stuck ADDRESS NAME NOTE | release ADDRESS",
				"Check and list the queue of functions to match, and keep the claims on it.", nil),
			"progress":      command("progress", "Count the matched functions and write the public report.", runProgress),
			"public-check":  command("public-check", "Refuse anything that must not be public.", runPublicCheck),
			"publish-pages": command("publish-pages", "Publish the progress site to a branch.", runPublishPages),
			"verify-target": cliargs.Command(Program+" verify-target EXE",
				"Say whether an executable is the one the project's target.json records.", nil),
			"refresh": cliargs.Command(Program+" refresh [--check] [DIR]",
				"Write the scaffold's own files of a project again, leaving every file a person changed.\n"+
					"--check reports and writes nothing.", nil),
		},
	}
}

// globalHelp is the usage of the tools under the name they were started with.
func globalHelp() string {
	return fmt.Sprintf(`%[2]s

  %[1]s help <command>          a command's flags
  %[1]s refresh [--check] [DIR] write the scaffold's own files of a project again
  %[1]s --version               the version of this binary
  %[1]s --update [--check]      install the newest release from GitHub, or only say whether there is one
  %[1]s --update-from <url>     the same from a GitHub repository or release URL

After an update the first run inside a scaffolded project refreshes the files Reddington wrote there and a person has
not changed. REDDINGTON_SKIP_REFRESH=1 turns that off.`, Program, strings.ReplaceAll(usageText, "reddington-tools", Program))
}
