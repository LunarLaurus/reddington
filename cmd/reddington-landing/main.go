// Command reddington-landing puts functions that Reddington proved SAME onto a decomp project's main branch. It has no
// listening port: one run is one project and one batch.
//
//	reddington-landing --batch DIR --release-tag TAG [--real] [settings...]
//
// DIR is the output folder of `reddington-x86gate rounds` (accepted.csv and accepted/). The run takes at most 25 functions,
// pushes one branch to the project's repository, regenerates the project's function list and STATUS.md with the project's own
// tools, checks locally, opens a pull request through prbot, merges it with a merge commit when the forge's check is green,
// and bisects a red one. A function that breaks the check is recorded as refused in the coordinator's ledger. Without --real it
// stops after the local check and changes nothing outside its own working copy. Every deployment value is a setting; see
// docs/settings.md. The forge token is read from the file or variable the operator names and goes only to the forge and to git.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"reddington/internal/adapters/x86/codemap"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/attribution"
	"reddington/internal/cliargs"
	"reddington/internal/landing"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/settings"
	"reddington/internal/worker"
)

const usageText = "usage: reddington-landing --batch DIR --release-tag TAG [--real] (see docs/settings.md for the other settings)"

// app holds what a test replaces.
type app struct {
	// Lookup reads the environment. Nil means the process environment.
	Lookup settings.Lookup
	// Client is the HTTP client for the forge and the coordinator. Nil means one with a timeout.
	Client *http.Client
	// Tools runs the project's tools. Nil means child processes in a clean environment.
	Tools landing.ToolRunner
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return (&app{}).run(ctx, os.Args[1:], os.Stdout, os.Stderr)
}

// values are the settings of one run.
type values struct {
	batch, tag                                    string
	real, retryRefused                            bool
	project, repo, remote, base, workdir          string
	srcDir, functionsFile, openFile, statusFile   string
	symbolsFile                                   string
	writeCommands, checkCommands                  []string
	statusCommand, checkName, branchPrefix        string
	limit                                         int
	forge, apiURL, tokenEnv, tokenFile, userAgent string
	poll, timeout, toolTimeout                    time.Duration
	creditLogin, creditName, creditEmail          string
	botName, botEmail                             string
	serverURL, configHash, verifierSeedFile       string
	target, family                                string
}

func (a *app) lookup() settings.Lookup {
	if a.Lookup != nil {
		return a.Lookup
	}
	return settings.ProcessEnv
}

// run returns the exit status: 0 done (a run that had nothing to land is done), 1 failed, 2 bad arguments.
func (a *app) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	fs := flag.NewFlagSet("reddington-landing", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, a.lookup())
	var v values
	bind(set, &v)
	if err := set.Parse(args); err != nil || fs.NArg() != 0 {
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "reddington-landing: %v\n", err)
		}
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	if err := v.validate(); err != nil {
		_, _ = fmt.Fprintf(stderr, "reddington-landing: %v\n", err)
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	report, err := a.landing(ctx, v, func(note string) { _, _ = fmt.Fprintln(stderr, note) })
	if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
		_, _ = fmt.Fprintln(stdout, string(raw))
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "reddington-landing: %v\n", err)
		return 1
	}
	return 0
}

func (v *values) validate() error {
	need := map[string]string{
		settings.LandingBatch.Flag: v.batch, settings.LandingReleaseTag.Flag: v.tag, settings.LandingProject.Flag: v.project,
		settings.LandingRepo.Flag: v.repo, settings.LandingRemote.Flag: v.remote, settings.LandingWorkdir.Flag: v.workdir,
		settings.LandingCreditLogin.Flag: v.creditLogin, settings.LandingCreditName.Flag: v.creditName,
		settings.LandingCreditEmail.Flag: v.creditEmail, settings.LandingBotName.Flag: v.botName, settings.LandingBotEmail.Flag: v.botEmail,
	}
	if v.real {
		need[settings.LandingAPIURL.Flag] = v.apiURL
		need[settings.LandingServerURL.Flag] = v.serverURL
		need[settings.LandingConfigHash.Flag] = v.configHash
		need[settings.LandingVerifierSeedFile.Flag] = v.verifierSeedFile
	}
	var missing []string
	for flagName, value := range need {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, "--"+flagName)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("missing: %s", strings.Join(missing, ", "))
	}
	if v.real && v.tokenEnv == "" && v.tokenFile == "" {
		return errors.New("a real landing needs --token-file or --token-env, the place the bot's token lives")
	}
	if v.forge != prbot.ForgeGitHub && v.forge != prbot.ForgeGitea {
		return fmt.Errorf("--forge must be %s or %s", prbot.ForgeGitHub, prbot.ForgeGitea)
	}
	if v.target != "" {
		if _, ok := codemap.Families[v.family]; !ok {
			return errors.New("--target needs --family borland or msvc")
		}
	}
	return nil
}

// landing runs one landing with the real parts.
func (a *app) landing(ctx context.Context, v values, note func(string)) (landing.Report, error) {
	batch, err := landing.ReadBatch(v.batch, v.tag)
	if err != nil {
		return landing.Report{}, err
	}
	opts, err := v.options()
	if err != nil {
		return landing.Report{}, err
	}
	env := landing.CleanEnv(func(name string) (string, bool) { s := a.lookup()(name); return s, s != "" }, landing.DefaultEnvNames)
	token, err := a.token(v)
	if err != nil && v.real {
		return landing.Report{}, err
	}
	repo := &landing.Repo{Dir: v.workdir, Remote: v.remote, Base: v.base, Bot: landing.GitIdentity{Name: v.botName, Email: v.botEmail},
		Token: token, Env: env, Timeout: v.toolTimeout}
	deps := landing.Deps{Repo: repo, Tools: a.Tools, Log: note}
	if deps.Tools == nil {
		deps.Tools = landing.ExecRunner{Env: env, Timeout: v.toolTimeout}
	}
	if deps.Tails, opts.TailFill, err = tails(v); err != nil {
		return landing.Report{}, err
	}
	if v.real {
		client := a.Client
		if client == nil {
			client = &http.Client{Timeout: v.toolTimeout}
		}
		creator, err := prbot.NewHTTPCreator(v.apiURL, token)
		if err != nil {
			return landing.Report{}, err
		}
		creator.Client, creator.UserAgent = client, v.userAgent
		host, err := prbot.NewHost(v.forge, v.apiURL, token)
		if err != nil {
			return landing.Report{}, err
		}
		host.Client, host.UserAgent = client, v.userAgent
		key, err := a.verifierKey(v)
		if err != nil {
			return landing.Report{}, err
		}
		deps.Creator, deps.Forge = creator, host
		deps.Coordinator = manifestCoordinator{client: client, url: strings.TrimRight(v.serverURL, "/"), project: v.project, hash: v.configHash}
		deps.Ledger = &landing.ServerLedger{URL: v.serverURL, Project: v.project, ConfigHash: v.configHash, Key: key, Client: client}
	}
	return landing.Land(ctx, opts, deps, batch)
}

// manifestCoordinator reads the project's declarations from the coordinator's signed manifest, for the project and config hash
// the run was given, and only when the manifest is signed by the key the project's own config pins.
type manifestCoordinator struct {
	client             *http.Client
	url, project, hash string
}

// PRLabels implements landing.Coordinator.
func (m manifestCoordinator) PRLabels(ctx context.Context, pin ed25519.PublicKey) ([]string, error) {
	manifest, err := worker.FetchManifestPinned(ctx, m.client, m.url, m.project, m.hash, base64.StdEncoding.EncodeToString(pin))
	if err != nil {
		return nil, err
	}
	return manifest.PRLabels, nil
}

func (v values) options() (landing.Options, error) {
	status, err := landing.ParseCommand(v.statusCommand)
	if err != nil {
		return landing.Options{}, fmt.Errorf("--status-command: %w", err)
	}
	write, err := parseAll(v.writeCommands, "reddington-tools function-list --write")
	if err != nil {
		return landing.Options{}, fmt.Errorf("--write-command: %w", err)
	}
	checks, err := parseAll(v.checkCommands, "reddington-tools public-check --history",
		"reddington-tools progress --status STATUS.md", "reddington-tools function-list --check")
	if err != nil {
		return landing.Options{}, fmt.Errorf("--check-command: %w", err)
	}
	return landing.Options{
		Project: landing.Project{ID: v.project, Repo: v.repo, SrcDir: v.srcDir, FunctionsFile: v.functionsFile, OpenFile: v.openFile,
			StatusFile: v.statusFile, SymbolsFile: v.symbolsFile, Write: write, Status: status, Checks: checks, CheckName: v.checkName},
		Credit:       attribution.Identity{Name: v.creditName, Email: v.creditEmail, Login: v.creditLogin},
		BranchPrefix: v.branchPrefix, Limit: v.limit, Real: v.real, RetryRefused: v.retryRefused, Poll: v.poll, Timeout: v.timeout,
	}, nil
}

func parseAll(lines []string, fallback ...string) ([]landing.Command, error) {
	if len(lines) == 0 {
		lines = fallback
	}
	out := make([]landing.Command, 0, len(lines))
	for _, line := range lines {
		c, err := landing.ParseCommand(line)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// token reads the bot's token from the file or the variable the operator named. It is never a setting itself.
func (a *app) token(v values) (string, error) {
	var store platform.Keyring
	switch {
	case v.tokenFile != "":
		store = platform.FileKeyring{Path: v.tokenFile}
	case v.tokenEnv != "":
		store = platform.EnvKeyring{Name: v.tokenEnv, Lookup: a.lookup()}
	default:
		return "", errors.New("no token source: give --token-file or --token-env")
	}
	return store.Get("", "")
}

func (a *app) verifierKey(v values) (ed25519.PrivateKey, error) {
	seed, err := platform.FileKeyring{Path: v.verifierSeedFile}.Get("", "")
	if err != nil {
		return nil, fmt.Errorf("--verifier-seed-file: %w", err)
	}
	key, err := worker.ParseSeed(seed)
	if err != nil {
		return nil, errors.New("--verifier-seed-file does not hold a base64 Ed25519 seed")
	}
	return key, nil
}

// tails opens the program to read the bytes after a landed function, when the operator named one.
func tails(v values) (landing.TailReader, []byte, error) {
	if v.target == "" {
		return nil, nil, nil
	}
	raw, err := os.ReadFile(v.target)
	if err != nil {
		return nil, nil, fmt.Errorf("--target: %w", err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("--target: %w", err)
	}
	return func(va uint32, n int) ([]byte, error) { return img.ReadAt(va, n) }, codemap.Families[v.family].Fill, nil
}
