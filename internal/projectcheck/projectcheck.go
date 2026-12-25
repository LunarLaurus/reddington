// Package projectcheck decides whether a project's committed Reddington files are complete and consistent. A project
// commits .reddington/config.toml and the lists it names, and this check is the one rule for that: the project's CI runs it
// through reddington-config-check, and a coordinator that keeps no clone runs the same code before it registers a project.
package projectcheck

import (
	"errors"
	"fmt"
	"net/url"
	"os"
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
	return check(configPath, opts, true, true)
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
	return check(configPath, opts, false, true)
}

// ConfigOnly checks the config file configPath and nothing next to it. The coordinator uses it when it reads the lists from
// its own clone of the project's repository (see CheckLists) and the file is only its host copy of the config.
func ConfigOnly(configPath string, opts config.Options) (*config.Config, error) {
	return check(configPath, opts, false, false)
}

// Lists holds the text of the lists a config names, as read and checked by CheckLists. A list the config does not name is nil;
// one that is named and empty is a non-nil empty slice.
type Lists struct {
	// Functions is the function list (work.functions) and Open the open list (work.open).
	Functions, Open []byte
	// Symbols is the symbol map (work.symbols). It is checked against its pin by CheckLists (not by ReadLists) and kept as text; it is not parsed here.
	Symbols []byte
}

// ReadFunc returns the bytes of the file a config names, by that name (for example "functions.toml"). The folder reader of a
// checkout and the reader of a git commit are both ReadFunc.
type ReadFunc func(name string) ([]byte, error)

// CheckLists checks the lists cfg names, read through read, as the project's CI does: a func-bytes project must name a
// function list and an open list, every named list must be readable and match its pinned SHA-256, and the function lists must
// parse. It returns the checked text, and one error that names every problem found.
func CheckLists(cfg *config.Config, read ReadFunc) (Lists, error) {
	return checkLists(cfg, read, true)
}

// ReadLists is CheckLists without the pins: the config's `*_sha256` fields are ignored. The coordinator uses it on its own
// clone, where it computes the hashes of the lists itself. A list the config names must still be readable, a func-bytes
// project must still name both lists, and the function lists must still parse.
func ReadLists(cfg *config.Config, read ReadFunc) (Lists, error) {
	return checkLists(cfg, read, false)
}

func checkLists(cfg *config.Config, read ReadFunc, pins bool) (Lists, error) {
	var out Lists
	var problems []error
	needLists := cfg.Build.MatchGate == config.MatchGateFuncBytes
	list := func(field, name, pin string, required bool) []byte {
		if !pins {
			pin = ""
		}
		switch {
		case name == "" && required:
			problems = append(problems, fmt.Errorf("work.%s: the config must name it, a project commits this list", field))
		case name != "":
			raw, err := read(name)
			if err == nil {
				err = gate.VerifyPinned(name, raw, pin)
			}
			if err != nil {
				problems = append(problems, fmt.Errorf("work.%s: function list: %w", field, err))
				return nil
			}
			if _, err := gate.ParseFunctions(raw); err != nil {
				problems = append(problems, fmt.Errorf("work.%s: %w", field, err))
				return nil
			}
			return nonNil(raw)
		}
		return nil
	}
	out.Functions = list("functions", cfg.Work.Functions, cfg.Work.FunctionsSHA256, needLists)
	out.Open = list("open", cfg.Work.Open, cfg.Work.OpenSHA256, needLists)
	if cfg.Work.Symbols != "" {
		raw, err := read(cfg.Work.Symbols)
		if err == nil {
			if pins {
				err = gate.VerifyPinned(cfg.Work.Symbols, raw, cfg.Work.SymbolsSHA256)
			}
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("work.symbols: %w", err))
		} else {
			out.Symbols = nonNil(raw)
		}
	}
	if len(problems) > 0 {
		return Lists{}, errors.Join(problems...)
	}
	return out, nil
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// folderReader reads the files next to a config from disk. Its errors read like gate.ReadPinned's, which this check has
// always reported.
func folderReader(dir string) ReadFunc {
	return func(name string) ([]byte, error) {
		file := filepath.Join(dir, name)
		raw, err := os.ReadFile(file) //nolint:gosec // G304: the path is the operator's own project folder joined with a name its config gives
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", file, err)
		}
		return raw, nil
	}
}

// check is Config, plus the committed server.url rule when committed is true, and the lists when lists is true.
func check(configPath string, opts config.Options, committed, lists bool) (*config.Config, error) {
	cfg, err := config.LoadWith(configPath, opts)
	if err != nil {
		return nil, fmt.Errorf("projectcheck: %w", err)
	}
	var problems []error
	if u, err := url.Parse(cfg.Server.URL); committed && err == nil && config.HTTPHostAllowed(u.Hostname()) {
		problems = append(problems, fmt.Errorf("server.url: the host %q is a private or loopback address or a single-label name; "+
			"a committed config names the project's public coordinator, and a machine on the LAN sets its own with --server", u.Hostname()))
	}
	if lists {
		if _, err := CheckLists(cfg, folderReader(filepath.Dir(configPath))); err != nil {
			problems = append(problems, err)
		}
	}
	if len(problems) > 0 {
		return cfg, fmt.Errorf("projectcheck: %s: %w", configPath, errors.Join(problems...))
	}
	return cfg, nil
}
