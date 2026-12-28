package main

import (
	"io"

	"reddington/internal/cli/assets"
	"reddington/internal/cli/unified"
)

func init() {
	register(unified.Tool{
		Name: "assets", Summary: "Install the pinned assets of a manifest.", Program: &assets.Program,
		Main: func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return assets.Main(args, stdout, stderr)
		},
	})
}
