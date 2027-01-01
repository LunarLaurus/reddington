package main

import (
	"io"

	"reddington/internal/cli/mipsgate"
	"reddington/internal/cli/unified"
)

func init() {
	register(unified.Tool{
		Name: "mipsgate", Summary: "The MIPS gate: decide whether a source reproduces a PS2 or N64 function.", Program: &mipsgate.Program,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return mipsgate.Main(args, stdout, stderr)
		},
	})
}
