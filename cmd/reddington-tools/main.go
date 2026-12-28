// Command reddington-tools is the small project tools under their own name. The same code is "reddington tools".
package main

import (
	"io"
	"os"

	"reddington/internal/cli/tools"
	"reddington/internal/cli/unified"
)

// version is stamped by a build (-X main.version=1.2.3). A build from source stays "dev".
var version = "dev"

func main() {
	tool := unified.Tool{Name: "tools", Program: &tools.Program, Refreshes: true,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return tools.Main(args, stdout, stderr)
		}}
	os.Exit(unified.Standalone(version, tool, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
