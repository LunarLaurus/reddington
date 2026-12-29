package main

import (
	"io"

	"reddington/internal/cli/unified"
	"reddington/internal/cli/verifier"
)

func init() {
	register(unified.Tool{
		Name: "verifier", Summary: "Gate a decomp project's pull requests, on the server host.", Program: &verifier.Program,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return verifier.Main(args, stdout, stderr)
		},
	})
}
