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
	"path/filepath"
	"strings"

	"reddington/internal/cliargs"
	"reddington/internal/layout"
	"reddington/internal/settings"
	"reddington/internal/tools/linkorder"
	"reddington/internal/tools/publiccheck"
	"reddington/internal/tools/queue"
	"reddington/internal/tools/verifytarget"
)

// Program is the name the help uses; the one binary sets "reddington tools" here.
var Program = "reddington-tools"

const usageText = "usage: reddington-tools public-check [--staged | --history | --dir PATH] [--repo PATH] | publish-pages [--site site] [--remote URL_OR_PATH] [--branch gh-pages] [--push] | function-list (--write | --check | --sha256) [--src src] [--out FILE] [--prefix tl] [--symbol source|multi] | verify-target EXE | link-order [--check] [--src src] [--out link.order] | next check | next list [N] | next claim ADDRESS NAME | next stuck ADDRESS NAME NOTE | next release ADDRESS"

// commands are the subcommands, each a function of its arguments and the two output streams that returns the exit code.
var commands = map[string]func(args []string, stdout, stderr io.Writer) int{
	"function-list": runFunctionList,
	"link-order":    runLinkOrder,
	"next":          runNext,
	"progress":      runProgress,
	"public-check":  runPublicCheck,
	"publish-pages": runPublishPages,
	"verify-target": runVerifyTarget,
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

func runVerifyTarget(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(stderr, "verify-target: give the executable\n"+usageText)
		return 2
	}
	return verifytarget.Run(root(), args[0], stdout, stderr)
}

func runNext(args []string, stdout, stderr io.Writer) int {
	// With [[version]] entries the queue is one program's: the folder the command runs in, else the only one.
	place, err := layout.Find(".")
	if err == nil && len(place.Record.Versions) > 0 {
		var unit layout.Unit
		if unit, err = place.Select(); err == nil {
			places := queue.Places{Config: unit.List("queue.toml"), Tables: unit.Tables(), Src: unit.Src(),
				Claims: unit.Path("claims")}
			return queue.Run(place.Up, places, args, stdout, stderr)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "next: %v\n", err)
		return 2
	}
	return queue.Run(root(), queue.Root, args, stdout, stderr)
}

func runLinkOrder(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-tools link-order", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	check := set.Bool(settings.ToolsCheck)
	// With [[version]] entries link.order is one program's: the folder the command runs in, else the only one.
	place, placeErr := layout.Find(".")
	sources, order, versioned := "src", "link.order", placeErr == nil && len(place.Record.Versions) > 0
	if versioned {
		var unit layout.Unit
		if unit, placeErr = place.Select(); placeErr == nil {
			sources, order = unit.Src(), unit.Path("link.order")
		}
	}
	src := set.String(settings.ToolsSrc.WithDefault(sources))
	out := set.String(settings.ToolsOut.WithDefault(order))
	if err := set.Parse(args); err != nil || flags.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "link-order: bad arguments\n"+usageText)
		return 2
	}
	// With several programs and none chosen, both files have to be named.
	if placeErr != nil && (set.Source(settings.ToolsSrc.Key) == "default" || set.Source(settings.ToolsOut.Key) == "default") {
		_, _ = fmt.Fprintf(stderr, "link-order: %v\n", placeErr)
		return 2
	}
	var top string
	if versioned {
		top = place.Up
	} else {
		top = root()
	}
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(top, p)
	}
	return linkorder.Run(abs(*src), abs(*out), *check, stdout, stderr)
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
