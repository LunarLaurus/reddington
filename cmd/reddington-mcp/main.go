// Command reddington-mcp is the stdio MCP bridge under its own name. The same code is "reddington mcp".
package main

import (
	"os"

	"reddington/internal/cli/mcp"
)

func main() {
	os.Exit(mcp.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
