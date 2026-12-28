package main

import (
	"io"

	"reddington/internal/cli/unified"
	"reddington/internal/cli/worker"
)

func init() {
	register(unified.Tool{
		Name: "worker", Summary: "Lease work, generate, score, sign and submit.", Program: &worker.Program,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return worker.Main(args, stdout, stderr)
		},
	})
}
