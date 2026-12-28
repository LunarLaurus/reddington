package main

import (
	"reddington/internal/cli/mcp"
	"reddington/internal/cli/unified"
)

func init() {
	register(unified.Tool{
		Name: "mcp", Summary: "The stdio MCP bridge for agents.", Program: &mcp.Program,
		Main: mcp.Main,
	})
}
