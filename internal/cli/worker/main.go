// Package worker is the contribution loop. As a command it runs the contributor contribution loop against a
// real Reddington server: it claims a signed shard, generates permute
// candidates, hashes and signs compact result rows, and submits them. With
// --process it also runs the trusted-side gate and publishes an attributed
// dry-run PR by default. A submission key is resolved from an explicit runtime
// flag/environment or the OS keychain; it is never bundled, logged or written
// to config or state.
package worker

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"reddington/internal/attribution"
	"reddington/internal/cliargs"
	"reddington/internal/config"
	"reddington/internal/contributor"
	"reddington/internal/engine"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/settings"
	"reddington/internal/trusted"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

// Program is the name the help uses; the one binary sets "reddington worker" here.
var Program = "reddington-worker"

type options struct {
	ConfigPath    string
	TreeDir       string
	ServerURL     string
	ProjectID     string
	ContributorID string
	Generator     string
	SubmissionKey string
	Function      string
	Target        string
	FunctionsFile string
	SymbolsFile   string
	OpenList      bool

	Process           bool
	ContributorName   string
	ContributorEmail  string
	ContributorLogin  string
	Repo              string
	Base              string
	Head              string
	Title             string
	ToolchainDir      string
	RealPR            bool
	PRAPIURL          string
	PRKeyringService  string
	PRKeyringUser     string
	PRTokenEnv        string
	PRTokenFile       string
	PRUseKeyring      bool
	PRUserAgent       string
	HTTPTimeout       time.Duration
	AllowHTTP         bool
	UseKeyring        bool
	SubmissionKeyFile string

	ContributorKeyFile string
}

// parseOptions reads the command line and then the process environment.
func parseOptions(args []string, stderr io.Writer) (options, error) {
	return parseOptionsEnv(args, stderr, settings.ProcessEnv)
}

// parseOptionsEnv is parseOptions over a given environment: flag, then environment, then default.
func parseOptionsEnv(args []string, stderr io.Writer, env settings.Lookup) (options, error) {
	var opts options
	fs := flag.NewFlagSet("reddington-worker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	set := settings.New(fs, env)
	set.StringVar(&opts.ConfigPath, settings.ProjectConfig)
	set.StringVar(&opts.TreeDir, settings.Tree)
	set.StringVar(&opts.ServerURL, settings.ServerURL)
	set.StringVar(&opts.ProjectID, settings.ProjectID)
	set.StringVar(&opts.ContributorID, settings.WorkerContributor)
	set.StringVar(&opts.Generator, settings.WorkerGenerator)
	set.StringVar(&opts.Function, settings.WorkerFunction)
	set.StringVar(&opts.Target, settings.Target)
	set.BoolVar(&opts.OpenList, settings.WorkerOpen)
	set.StringVar(&opts.SymbolsFile, settings.SymbolsFile)
	set.StringVar(&opts.FunctionsFile, settings.FunctionsFile)
	set.StringVar(&opts.SubmissionKey, settings.WorkerSubmissionKey)
	set.BoolVar(&opts.Process, settings.WorkerProcess)
	set.StringVar(&opts.ContributorName, settings.WorkerContributorName)
	set.StringVar(&opts.ContributorEmail, settings.WorkerContributorEmail)
	set.StringVar(&opts.ContributorLogin, settings.WorkerContributorLogin)
	set.StringVar(&opts.Repo, settings.PRRepo)
	set.StringVar(&opts.Base, settings.PRBase)
	set.StringVar(&opts.Head, settings.PRHead)
	set.StringVar(&opts.Title, settings.PRTitle)
	set.StringVar(&opts.ToolchainDir, settings.ToolchainDir)
	set.BoolVar(&opts.RealPR, settings.PRRealPR)
	set.StringVar(&opts.PRAPIURL, settings.PRAPIURL)
	set.StringVar(&opts.PRKeyringService, settings.PRKeyringService)
	set.StringVar(&opts.PRKeyringUser, settings.PRKeyringUser)
	set.StringVar(&opts.PRTokenEnv, settings.PRTokenEnv)
	set.StringVar(&opts.PRTokenFile, settings.PRTokenFile)
	set.BoolVar(&opts.PRUseKeyring, settings.PRUseKeyring)
	set.StringVar(&opts.PRUserAgent, settings.PRUserAgent)
	set.DurationVar(&opts.HTTPTimeout, settings.HTTPTimeout)
	set.BoolVar(&opts.AllowHTTP, settings.AllowHTTP)
	set.BoolVar(&opts.UseKeyring, settings.UseKeyring)
	set.StringVar(&opts.SubmissionKeyFile, settings.SubmissionKeyFile)
	set.StringVar(&opts.ContributorKeyFile, settings.ContributorKeyFile)
	if err := set.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments")
	}
	if set.Source(settings.WorkerSubmissionKey.Key) != "flag" {
		// A key from the environment is not an explicit one: the run resolves it as before (variable, then keyring).
		opts.SubmissionKey = ""
	}
	return opts, nil
}

// app holds injectable runtime dependencies. Production wires the real OS
// keyring and default HTTP client; tests inject a fake keyring and an httptest
// client. No secret is ever stored in app or in a file.
type app struct {
	Env     func(string) string
	Keyring platform.Keyring
	Client  *http.Client
	Runner  verify.Runner
}

// lookup is the environment a run reads: the injected one, or the process environment.
func (a *app) lookup() settings.Lookup {
	if a.Env != nil {
		return a.Env
	}
	return settings.ProcessEnv
}

func (a *app) Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if cliargs.Handle(args, helpTable(), stdout) {
		return nil
	}
	if len(args) > 0 && (args[0] == "connect" || args[0] == "preflight") {
		lookup := a.lookup()
		code := 0
		if args[0] == "connect" {
			code = runConnect(ctx, args[1:], stdout, stderr, a.Keyring, lookup)
		} else {
			code = runPreflight(ctx, args[1:], stdout, stderr, a.Keyring, lookup, a.Client)
		}
		if code != 0 {
			return exitError{code: code}
		}
		return nil
	}
	if len(args) > 0 && args[0] == "manifest" {
		if code := runManifest(ctx, args[1:], stdout, stderr, a.lookup(), a.Client); code != 0 {
			return exitError{code: code}
		}
		return nil
	}
	if len(args) > 0 && args[0] == "keygen" {
		if code := runKeygen(args[1:], stdout, stderr, a.lookup()); code != 0 {
			return exitError{code: code}
		}
		return nil
	}
	lookup := a.lookup()
	opts, err := parseOptionsEnv(args, stderr, lookup)
	if err != nil {
		return err
	}
	keyring := withOptIn(a.Keyring, opts.UseKeyring)
	var keys worker.KeySource = worker.ExplicitKey{Seed: opts.SubmissionKey}
	if strings.TrimSpace(opts.SubmissionKey) == "" {
		keys = worker.ConfiguredKeySource(lookup, opts.SubmissionKeyFile, keyring)
	}

	res, err := worker.Run(ctx, worker.Options{
		AllowHTTP:     opts.AllowHTTP,
		ConfigPath:    opts.ConfigPath,
		TreeDir:       opts.TreeDir,
		ServerURL:     opts.ServerURL,
		ProjectID:     opts.ProjectID,
		ContributorID: opts.ContributorID,
		Generator:     opts.Generator,
		Function:      opts.Function,
		Target:        opts.Target,
		FunctionsFile: opts.FunctionsFile,
		SymbolsFile:   opts.SymbolsFile,
		OpenList:      opts.OpenList,
		CompilerDir:   opts.ToolchainDir,
		Client:        a.Client,
		Keys:          keys,
		Contributors:  contributors(opts, lookup, keyring),
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, describeRun(res, opts.Function))
	for _, line := range matchLines(res, opts.Function) {
		_, _ = fmt.Fprintln(stdout, line)
	}

	if !opts.Process {
		return nil
	}
	if len(res.MatchKeys) == 0 {
		_, _ = fmt.Fprintln(stdout, "no claimed match to process")
		return nil
	}
	creator, err := a.prCreator(opts, res.ProjectID)
	if err != nil {
		return err
	}
	runner := a.Runner
	if runner == nil {
		runner = verify.CommandRunner{}
	}
	procOpts := []trusted.Option{trusted.WithCreator(creator)}
	serverURL := opts.ServerURL
	if serverURL == "" {
		serverURL = res.Config.Server.URL
	}
	sink, err := verifierSink(serverURL, lookup, a.httpClient(opts))
	if err != nil {
		return err
	}
	if sink != nil {
		procOpts = append(procOpts, trusted.WithSink(sink))
	}
	processor := trusted.New(verify.New(runner, nil), procOpts...)
	for _, key := range keysToProcess(res) {
		row, ok := findRow(res.Rows, key)
		if !ok {
			continue
		}
		candidate, ok := res.Candidates[key]
		if !ok {
			return fmt.Errorf("no local candidate for claimed row %s", key)
		}
		sub, err := buildSubmission(res, opts, row, candidate)
		if err != nil {
			return err
		}
		out, err := processor.Process(ctx, res.Config, opts.TreeDir, opts.ToolchainDir, sub)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "verified %s: PR %s (#%d)\n", key, out.PR.URL, out.PR.Number)
		for _, line := range strings.Split(out.Body, "\n") {
			if strings.HasPrefix(line, "Co-authored-by:") {
				_, _ = fmt.Fprintln(stdout, line)
			}
		}
	}
	return nil
}

// httpClient is the injected client, or one that gives up after the configured time.
func (a *app) httpClient(opts options) *http.Client {
	if a.Client != nil {
		return a.Client
	}
	return &http.Client{Timeout: opts.HTTPTimeout}
}

// tokenStore picks where the PR token lives: the named file, else the named environment variable, else (only when asked
// for) the OS keyring. The token itself is never a setting: only its location is.
func (a *app) tokenStore(opts options) (platform.Keyring, error) {
	switch {
	case opts.PRTokenFile != "":
		return probed(platform.FileKeyring{Path: opts.PRTokenFile})
	case opts.PRTokenEnv != "":
		return probed(platform.EnvKeyring{Name: opts.PRTokenEnv, Lookup: a.lookup()})
	case opts.PRUseKeyring:
		if a.Keyring != nil {
			return a.Keyring, nil
		}
		return platform.OSKeyring{}, nil
	}
	return nil, errors.New("no PR token source: give --pr-token-file or --pr-token-env, or --pr-use-keyring")
}

// probed returns a file or environment store once it is known to hold a token. The failure of those two names the file or
// the variable and never a value, so it can be shown, unlike the failure of the OS keyring.
func probed(store platform.Keyring) (platform.Keyring, error) {
	if _, err := store.Get("", ""); err != nil {
		return nil, err
	}
	return store, nil
}

// prCreator keeps the dry run as the default. A real PR is only possible with the explicit --real-pr flag, an API URL and
// a token from the store the operator named.
func (a *app) prCreator(opts options, projectID string) (prbot.PRCreator, error) {
	if !opts.RealPR {
		return prbot.DryRunCreator{}, nil
	}
	store, err := a.tokenStore(opts)
	if err != nil {
		return nil, fmt.Errorf("real PR creation requires --real-pr, --pr-api-url and a token source: %w", err)
	}
	creator, err := trusted.RealPRCreatorWith(store, opts.PRKeyringService, opts.PRKeyringUser, opts.PRAPIURL,
		func(c *prbot.HTTPCreator) {
			c.Client = a.httpClient(opts)
			c.UserAgent = opts.PRUserAgent
		})
	if err != nil {
		return nil, fmt.Errorf("real PR creation requires --real-pr, --pr-api-url and a token source: %w", err)
	}
	return creator, nil
}

func findRow(rows []protocol.ResultRow, key string) (protocol.ResultRow, bool) {
	for _, row := range rows {
		if row.Key == key {
			return row, true
		}
	}
	return protocol.ResultRow{}, false
}

// buildSubmission assembles what the trusted processor needs for one claimed row. A func-bytes project also needs the
// function, the target and the function list, which the contributor names on the command line, and the run data of the
// manifest the run verified, which the lists are checked against.
func buildSubmission(res worker.Result, opts options, row protocol.ResultRow, candidate engine.Candidate) (trusted.Submission, error) {
	sub := trusted.Submission{
		ProjectID: res.ProjectID, ConfigHash: res.ConfigHash,
		JobKey: res.Lease.JobKey, ContributorID: res.ContributorID,
		Row: row, Candidate: candidate,
		Identity: attribution.Identity{
			Name: opts.ContributorName, Email: opts.ContributorEmail, Login: opts.ContributorLogin,
		},
		CreateOptions: prbot.CreateOptions{
			Repo: opts.Repo, Base: opts.Base, Head: opts.Head, Title: opts.Title,
			Contributor: opts.ContributorLogin,
		},
	}
	if res.Config != nil && res.Config.Build.MatchGate == config.MatchGateFuncBytes {
		if opts.Function == "" || opts.Target == "" || opts.FunctionsFile == "" {
			return trusted.Submission{}, errors.New("--process on a func-bytes project needs --function, --target and --functions")
		}
		sub.FuncBytes = &trusted.FuncBytes{Function: opts.Function, Target: opts.Target, FunctionsFile: opts.FunctionsFile, Symbols: opts.SymbolsFile,
			OpenList: opts.OpenList, RunData: res.RunData}
	}
	return sub, nil
}

// verifierSink builds the sink that tells the coordinator which functions the trusted verifier confirmed. It exists only when
// the verifier's seed is in the environment (REDDINGTON_VERIFIER_SEED, base64): a contributor who is not the project's trusted
// verifier has none, and the coordinator would refuse a confirmation they signed with any other key.
func verifierSink(serverURL string, lookup func(string) string, client *http.Client) (trusted.Sink, error) {
	seed := settings.FromEnv(lookup, settings.WorkerVerifierSeed)
	if file := strings.TrimSpace(settings.FromEnv(lookup, settings.WorkerVerifierSeedFile)); file != "" {
		if seed != "" {
			return nil, errors.New("give the verifier's seed once: " + settings.WorkerVerifierSeed.Env + " or " +
				settings.WorkerVerifierSeedFile.Env + ", not both")
		}
		fromFile, err := platform.FileKeyring{Path: file}.Get("", "")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", settings.WorkerVerifierSeedFile.Env, err)
		}
		seed = fromFile
	}
	if seed == "" {
		return nil, nil
	}
	key, err := worker.ParseSeed(seed)
	if err != nil {
		return nil, errors.New(settings.WorkerVerifierSeed.Env + " is not a base64 Ed25519 seed")
	}
	return &trusted.ServerVerifiedSink{ServerURL: serverURL, Key: key, Client: client}, nil
}

// keysToProcess chooses which claimed rows the trusted processor verifies. A ROM project keeps its one claimed row per run.
// A func-bytes run is about one function, and several rows (four switch sets can reproduce the same function) are all the
// same function: it is verified once and gets one pull request, for the shortest set: the fewest switches, then the first by
// text, then the key. The choice does not depend on the row hashes, so a rerun picks the same set.
func keysToProcess(res worker.Result) []string {
	keys := append([]string(nil), res.MatchKeys...)
	if res.Config == nil || res.Config.Build.MatchGate != config.MatchGateFuncBytes || len(keys) == 0 {
		return keys
	}
	switches := func(key string) int {
		c, ok := res.Candidates[key]
		if !ok {
			return math.MaxInt // a key with no candidate never wins over a named set
		}
		return len(strings.Fields(strings.TrimPrefix(c.Name, "flags:")))
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if sa, sb := switches(a), switches(b); sa != sb {
			return sa < sb
		}
		if na, nb := res.Candidates[a].Name, res.Candidates[b].Name; na != nb {
			return na < nb
		}
		return a < b
	})
	return keys[:1]
}

// describeRun is the one line a run prints. A run that offered nothing says so plainly, rather than reporting "accepted 0
// row(s)": the lease was claimed but no candidate was generated, for example because the function's source header already
// says MATCH.
func describeRun(res worker.Result, function string) string {
	head := fmt.Sprintf("project %s config %s lease %s job %s: ", res.ProjectID, res.ConfigHash, res.Lease.ID, res.Lease.JobKey)
	if res.Lease.ID == "" {
		head = fmt.Sprintf("project %s config %s: ", res.ProjectID, res.ConfigHash)
	}
	if !res.Submitted && len(res.Candidates) == 0 {
		if function != "" {
			line := head + "no candidates for this function"
			if res.Lease.ID == "" {
				line += ", no lease claimed"
			}
			if res.Why != "" {
				line += " (" + res.Why + ")"
			}
			return line
		}
		return head + "no candidates in this shard"
	}
	return head + fmt.Sprintf("accepted %d row(s)", res.Accepted)
}

// matchLines is one line per claimed match of a single-function run, naming the winning candidate (for the flags generator
// the name carries the switch set), so a container log shows what won. It is empty without a function or without a match.
func matchLines(res worker.Result, function string) []string {
	if function == "" {
		return nil
	}
	var lines []string
	for _, key := range res.MatchKeys {
		lines = append(lines, "match: "+function+" "+res.Candidates[key].Name)
	}
	sort.Strings(lines)
	return lines
}

// exitError carries the exit status of a subcommand that has already printed its message.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// contributors is the identity store a run may use: the key file when named (flag or environment), else the OS keyring. The
// server URL stays empty here; the worker fills in the one it connects to.
func contributors(opts options, lookup func(string) string, keyring platform.Keyring) *contributor.Store {
	store := contributorStore(opts.ContributorKeyFile, lookup, keyring, opts.ServerURL)
	return &store
}

// Main runs the worker and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	a := &app{Env: os.Getenv} // the OS keyring is used only when --use-keyring asks for it
	if err := a.Run(context.Background(), args, stdout, stderr); err != nil {
		var exit exitError
		if errors.As(err, &exit) {
			return exit.code // the subcommand already said what was wrong
		}
		_, _ = fmt.Fprintln(stderr, "reddington-worker:", err)
		return 1
	}
	return 0
}
