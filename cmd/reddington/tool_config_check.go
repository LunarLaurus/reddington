package main

import (
	"io"

	"reddington/internal/cli/configcheck"
	"reddington/internal/cli/unified"
)

func init() {
	register(unified.Tool{
		Name: "config-check", Summary: "Check a project's config and print its id and hash.", Program: &configcheck.Program,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return configcheck.Main(args, stdout, stderr)
		},
	})
}
