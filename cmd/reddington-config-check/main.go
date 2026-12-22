// Command reddington-config-check parses, validates and identifies one
// .reddington/config.toml file.
package main

import (
	"fmt"
	"io"
	"os"

	"reddington/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: reddington-config-check <path-to-config.toml>")
		return 2
	}
	c, err := config.Load(args[0])
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config check: %v\n", err)
		return 1
	}
	hash, err := config.ConfigHash(c)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config check: %v\n", err)
		return 1
	}
	id, err := config.ProjectID(c)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config check: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "project_id: %s\nconfig_hash: %s\n", id, hash)
	return 0
}
