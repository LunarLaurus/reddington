// Package tools is the small project tools. As a command it holds the small tools a decompilation project used to
// carry as Python scripts, as one native program:
//
//	reddington-tools public-check [--staged | --history | --dir PATH] [--repo PATH]
//	reddington-tools function-list (--write | --check | --sha256) [--src src] [--out FILE] [--prefix tl] [--symbol source|multi]
//
// Each subcommand keeps the output and the exit codes of the script it replaces.
package tools

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"reddington/internal/cliargs"
	"reddington/internal/settings"
	"reddington/internal/tools/publiccheck"
)

// Program is the name the help uses; the one binary sets "reddington tools" here.
var Program = "reddington-tools"

const usageText = "usage: reddington-tools public-check [--staged | --history | --dir PATH] [--repo PATH] | publish-pages [--site site] [--remote URL_OR_PATH] [--branch gh-pages] [--push] | function-list (--write | --check | --sha256) [--src src] [--out FILE] [--prefix tl] [--symbol source|multi]"

// commands are the subcommands, each a function of its arguments and the two output streams that returns the exit code.
var commands = map[string]func(args []string, stdout, stderr io.Writer) int{
	"function-list": runFunctionList,
	"progress":      runProgress,
	"public-check":  runPublicCheck,
	"publish-pages": runPublishPages,
}

func run(args []string, stdout, stderr io.Writer) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	if command, ok := commands[args[0]]; ok {
		return command(args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "reddington-tools: unknown command %q\n%s\n", args[0], usageText)
	return 2
}

func runPublicCheck(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-tools public-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	staged := set.Bool(settings.ToolsStaged)
	history := set.Bool(settings.ToolsHistory)
	dir := set.String(settings.ToolsDir)
	repo := set.String(settings.ToolsRepo)
	if err := set.Parse(args); err != nil || flags.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "public-check: bad arguments\n"+usageText)
		return 2
	}
	modes := 0
	for _, on := range []bool{*staged, *history, *dir != ""} {
		if on {
			modes++
		}
	}
	if modes > 1 {
		_, _ = fmt.Fprintln(stderr, "public-check: --staged, --history and --dir exclude each other")
		return 2
	}
	return publiccheck.Run(publiccheck.Options{Staged: *staged, History: *history, Dir: *dir, Repo: *repo, Root: root()},
		stdout, stderr)
}

// root is the top of the repository the tool is run in, or the current folder outside one.
func root() string {
	if out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil { //nolint:gosec // G204: fixed arguments
		return strings.TrimSpace(string(out))
	}
	wd, _ := os.Getwd()
	return wd
}

// Main runs one of the project tools and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int { return run(args, stdout, stderr) }
