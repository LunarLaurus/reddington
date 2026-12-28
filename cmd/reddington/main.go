// Command reddington is the contributor's one binary. With flags it is the client, which sets up a project's pinned
// assets, checks the player's copy of the target and serves the local status page. Its subcommands are the other
// contributor tools (x86gate, tools, mcp, worker, config-check, assets), each in its own file here so that a build can
// leave one out. A copy or link named reddington-<tool> is that tool. See docs/CLI.md.
package main

import (
	"io"
	"os"
	"slices"
	"strings"

	"reddington/internal/cli/client"
	"reddington/internal/cli/unified"
	"reddington/internal/selfgate"
)

// version is stamped by the release build (-X main.version=1.2.3). A build from source stays "dev", which never updates
// itself and never refreshes a project.
var version = "dev"

// registered are the tools this build holds.
var registered []unified.Tool

func register(t unified.Tool) { registered = append(registered, t) }

func app() unified.App {
	tools := slices.Clone(registered)
	slices.SortFunc(tools, func(a, b unified.Tool) int { return strings.Compare(a.Name, b.Name) })
	return unified.App{Version: version, Client: client.Main, ClientHelp: client.Help, Tools: tools}
}

func run(argv0 string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return app().Run(argv0, args, stdin, stdout, stderr)
}

// useOwnGate makes a worker run the gate of this binary where a verify command names reddington-x86gate, so it never
// runs an older copy that is still on PATH.
func useOwnGate() {
	if exe, err := os.Executable(); err == nil {
		selfgate.Use(exe)
	}
}

func main() {
	useOwnGate()
	os.Exit(run(os.Args[0], os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
