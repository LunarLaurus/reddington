package main

import (
	"io"

	"reddington/internal/cli/unified"
	"reddington/internal/cli/x86gate"
)

func init() {
	register(unified.Tool{
		Name: "x86gate", Summary: "The x86 gate: decide whether a source reproduces a function, and its tools.", Program: &x86gate.Program,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return x86gate.Main(args, stdout, stderr)
		},
	})
}
