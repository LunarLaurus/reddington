// Command reddington-config-check parses, validates and identifies one .reddington/config.toml file. With the word
// "project" and a checkout it also checks the files the config names: a project must commit its function list and its
// open list, and each must match its pinned SHA-256.
//
//	reddington-config-check [--allow-http] <path-to-config.toml>
//	reddington-config-check [--allow-http] project <checkout>
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/config"
	"reddington/internal/projectcheck"
	"reddington/internal/settings"
)

const usage = "usage: reddington-config-check [--allow-http] <path-to-config.toml>\n" +
	"       reddington-config-check [--allow-http] project <checkout>"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-config-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	allowHTTP := set.Bool(settings.AllowHTTP)
	err := set.Parse(args)
	project := err == nil && fs.NArg() == 2 && fs.Arg(0) == "project"
	if err != nil || (fs.NArg() != 1 && !project) {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	opts := config.Options{AllowHTTP: *allowHTTP}
	var c *config.Config
	if project {
		// The whole checkout: the config, the lists it names and their pins. The project's CI runs this.
		c, err = projectcheck.Checkout(fs.Arg(1), opts)
	} else {
		c, err = config.LoadWith(fs.Arg(0), opts)
	}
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
