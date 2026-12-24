// Command reddington-config-check parses, validates and identifies one
// .reddington/config.toml file.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/config"
	"reddington/internal/settings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-config-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	allowHTTP := set.Bool(settings.AllowHTTP)
	if err := set.Parse(args); err != nil || fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: reddington-config-check [--allow-http] <path-to-config.toml>")
		return 2
	}
	c, err := config.LoadWith(fs.Arg(0), config.Options{AllowHTTP: *allowHTTP})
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
	if c.Landing != nil {
		_, _ = fmt.Fprintf(stdout, "pr_labels: %s\n", strings.Join(c.Landing.PRLabels, ", "))
	}
	return 0
}
