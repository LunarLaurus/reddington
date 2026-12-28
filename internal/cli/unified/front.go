// Package unified is the front of the reddington binary. It picks the tool that was asked for, by subcommand or by the
// name the binary runs under, and holds what every tool shares: help, version, update and refresh.
package unified

import (
	"context"
	"fmt"
	"io"
	"path"
	"strings"

	"reddington/internal/cliargs"
)

// Name is the name of the binary and of its release assets.
const Name = "reddington"

// Tool is one program inside the binary. A tool is also run by the binary copied or linked under reddington-<Name>.
type Tool struct {
	// Name is the subcommand, such as "x86gate".
	Name string
	// Summary is the tool's line in the help.
	Summary string
	// Main runs the tool and returns the exit code.
	Main func(args []string, stdin io.Reader, stdout, stderr io.Writer) int
	// Program receives the name the tool's help shows.
	Program *string
	// Refreshes says that the first run of a new version may refresh the scaffolded project it runs in. It stays false
	// for a tool whose output or checkout a machine depends on.
	Refreshes bool
}

// App is the binary: the client, which takes the flags, and the tools.
type App struct {
	// Version is what the release build stamped, such as 1.2.3, or "dev".
	Version string
	// Client runs the contributor client.
	Client func(args []string, stdout, stderr io.Writer) int
	// ClientHelp prints the client's usage and flags.
	ClientHelp func(io.Writer)
	// Tools are the subcommands.
	Tools []Tool
}

// Alias is the tool that the name the binary was started under stands for. Any other name, such as the file name of a
// release asset, is the front itself.
func (a App) Alias(argv0 string) (Tool, bool) {
	base := strings.ToLower(path.Base(strings.ReplaceAll(argv0, `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	for _, t := range a.Tools {
		if base == Name+"-"+t.Name {
			return t, true
		}
	}
	return Tool{}, false
}

// tool is the subcommand of that name.
func (a App) tool(name string) (Tool, bool) {
	for _, t := range a.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// Run runs the binary started as argv0 with args and returns the exit code.
func (a App) Run(argv0 string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	version = a.Version
	if t, ok := a.Alias(argv0); ok {
		return a.runTool(t, Name+"-"+t.Name, args, stdin, stdout, stderr)
	}
	if len(args) > 0 {
		if t, ok := a.tool(args[0]); ok {
			return a.runTool(t, Name+" "+t.Name, args[1:], stdin, stdout, stderr)
		}
		// "help <tool> ..." is that tool's help.
		if len(args) > 1 && args[0] == "help" {
			if t, ok := a.tool(args[1]); ok {
				return a.runTool(t, Name+" "+t.Name, append([]string{"help"}, args[2:]...), stdin, stdout, stderr)
			}
		}
	}
	if cliargs.Handle(args, a.helpTable(), stdout) {
		return 0
	}
	if len(args) > 0 {
		if code, done := shared(Name, args, true, stdout, stderr); done {
			return code
		}
	}
	refreshAfterUpdate(stderr)
	return a.Client(args, stdout, stderr)
}

// Standalone runs one tool built as a program of its own, with the flags every tool shares.
func Standalone(build string, t Tool, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	version = build
	return App{}.runTool(t, Name+"-"+t.Name, args, stdin, stdout, stderr)
}

// runTool runs one tool under the name program.
func (a App) runTool(t Tool, program string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if t.Program != nil {
		*t.Program = program
	}
	// The tools have no help for refresh of their own, so asking for help never reaches it.
	if len(args) > 0 && !asksHelp(args) {
		if code, done := shared(program, args, t.Refreshes, stdout, stderr); done {
			return code
		}
		if t.Refreshes {
			refreshAfterUpdate(stderr)
		}
	}
	return t.Main(args, stdin, stdout, stderr)
}

// asksHelp says whether the arguments ask for help.
func asksHelp(args []string) bool {
	if args[0] == "help" {
		return true
	}
	for _, a := range args {
		if cliargs.IsHelpFlag(a) {
			return true
		}
	}
	return false
}

// shared handles --version, --update, --update-from and, where refreshes is true, refresh. It reports whether it did.
func shared(program string, args []string, refreshes bool, stdout, stderr io.Writer) (int, bool) {
	switch first := args[0]; {
	case first == "--version" || (first == "version" && refreshes):
		_, _ = fmt.Fprintln(stdout, program, versionText())
		if exe, ok := runningFile(""); ok && version != "dev" {
			warnOtherGate(exe, stderr)
		}
		return 0, true
	case first == "--update" || first == "--update-from" || strings.HasPrefix(first, "--update-from="):
		return runUpdate(context.Background(), args, updateConfig(), stdout, stderr), true
	case first == "refresh" && refreshes:
		return runRefresh(args[1:], stdout, stderr), true
	}
	return 0, false
}

// helpTable is the front's help: the client's flags, then the tools and what every one of them shares.
func (a App) helpTable() cliargs.HelpTable {
	return cliargs.HelpTable{
		Usage: func(w io.Writer) {
			a.ClientHelp(w)
			_, _ = fmt.Fprintf(w, "\nTools (\"%s help <tool>\" prints a tool's help):\n", Name)
			for _, t := range a.Tools {
				_, _ = fmt.Fprintf(w, "  %-13s %s\n", t.Name, t.Summary)
			}
			_, _ = fmt.Fprint(w, sharedHelp)
		},
		Commands: map[string]func(io.Writer){
			"refresh": cliargs.Command(Name+" refresh [--check] [DIR]", refreshSummary, nil),
		},
	}
}

const refreshSummary = "Write the scaffold's own files of a project again, leaving every file a person changed.\n" +
	"--check reports and writes nothing."

const sharedHelp = `
A copy of this binary, or a link to it, named reddington-<tool> is that tool.

  reddington --version               the version of this binary
  reddington --update [--check]      install the newest release from GitHub (LunarLaurus/reddington),
                                     or with --check only say whether there is one
  reddington --update-from <url>     the same from a GitHub repository or release URL
  reddington refresh [--check] [DIR] write the scaffold's own files of a project again

After an update the first run of the client or of a project tool inside a scaffolded project refreshes the files
Reddington wrote there and a person has not changed. REDDINGTON_SKIP_REFRESH=1 turns that off.
`
