// Package projectcheck decides whether a project's committed Reddington files are complete and consistent. A project
// commits .reddington/config.toml and the lists it names, and this check is the one rule for that: the project's CI runs it
// through reddington-config-check, and the coordinator runs the same code before it registers a project.
package projectcheck

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/config"
)

// FolderName is the folder of a project checkout that holds the Reddington files.
const FolderName = ".reddington"

// ConfigFileName is the project's config inside FolderName.
const ConfigFileName = "config.toml"

// ConfigPath is where a project checkout keeps its config.
func ConfigPath(checkout string) string {
	return filepath.Join(checkout, FolderName, ConfigFileName)
}

// Checkout checks the committed project checkout rooted at dir: everything Config checks, and also that the committed
// server.url names no private or loopback address and no single-label name, because a public repository must name the
// project's public coordinator. The project's CI runs this through reddington-config-check project.
func Checkout(dir string, opts config.Options) (*config.Config, error) {
	configPath := ConfigPath(dir)
	return check(configPath, opts, true)
}

// Config checks the project whose config is the file configPath, with the lists next to it. The coordinator runs it on a
// project's config_path before registering it. That file is the host's own copy, which names the coordinator by its LAN
// address, so the server.url rule of Checkout does not apply here.
//
// It returns the config when it can be read, and an error that names every problem found: the config missing or invalid,
// a required list not named, a named list missing, a list that does not match its pinned SHA-256 or that does not parse. A
// project whose gate works one function at a time (func-bytes) must name a function list and an open list; a project of
// another gate is not required to have either, but a list it names is checked like any other. A symbol map is checked when
// the config names one.
func Config(configPath string, opts config.Options) (*config.Config, error) {
	return check(configPath, opts, false)
}

// check is Config, plus the committed server.url rule when committed is true.
func check(configPath string, opts config.Options, committed bool) (*config.Config, error) {
	cfg, err := config.LoadWith(configPath, opts)
	if err != nil {
		return nil, fmt.Errorf("projectcheck: %w", err)
	}
	dir := filepath.Dir(configPath)
	var problems []error
	if u, err := url.Parse(cfg.Server.URL); committed && err == nil && config.HTTPHostAllowed(u.Hostname()) {
		problems = append(problems, fmt.Errorf("server.url: the host %q is a private or loopback address or a single-label name; "+
			"a committed config names the project's public coordinator, and a machine on the LAN sets its own with --server", u.Hostname()))
	}
	needLists := cfg.Build.MatchGate == config.MatchGateFuncBytes
	list := func(field, name, pin string, required bool) {
		switch {
		case name == "" && required:
			problems = append(problems, fmt.Errorf("work.%s: the config must name it, a project commits this list", field))
		case name != "":
			if _, err := gate.LoadFunctions(filepath.Join(dir, name), pin); err != nil {
				problems = append(problems, fmt.Errorf("work.%s: %w", field, err))
			}
		}
	}
	list("functions", cfg.Work.Functions, cfg.Work.FunctionsSHA256, needLists)
	list("open", cfg.Work.Open, cfg.Work.OpenSHA256, needLists)
	if cfg.Work.Symbols != "" {
		if _, err := gate.ReadPinned(filepath.Join(dir, cfg.Work.Symbols), cfg.Work.SymbolsSHA256); err != nil {
			problems = append(problems, fmt.Errorf("work.symbols: %w", err))
		}
	}
	if len(problems) > 0 {
		return cfg, fmt.Errorf("projectcheck: %s: %w", configPath, errors.Join(problems...))
	}
	return cfg, nil
}
