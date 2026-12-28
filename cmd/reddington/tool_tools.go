package main

import (
	"io"

	"reddington/internal/cli/tools"
	"reddington/internal/cli/unified"
)

func init() {
	register(unified.Tool{
		Name: "tools", Summary: "The small project tools: checks, function list, progress, pages.", Program: &tools.Program, Refreshes: true,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return tools.Main(args, stdout, stderr)
		},
	})
}
