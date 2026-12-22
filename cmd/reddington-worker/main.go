// Command reddington-worker runs the contributor contribution loop against a
// real Reddington server: it claims a signed shard, generates permute
// candidates, hashes and signs compact result rows, and submits them. With
// --process it also runs the trusted-side gate and publishes an attributed
// dry-run PR by default. A submission key is resolved from an explicit runtime
// flag/environment or the OS keychain; it is never bundled, logged or written
// to config or state.
package main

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

	"reddington/internal/attribution"
	"reddington/internal/config"
	"reddington/internal/contributor"
	"reddington/internal/engine"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/trusted"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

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

	Process          bool
	ContributorName  string
	ContributorEmail string
	ContributorLogin string
	Repo             string
	Base             string
	Head             string
	Title            string
	ToolchainDir     string
	RealPR           bool
	PRAPIURL         string
	PRKeyringService string
	PRKeyringUser    string

	ContributorKeyFile string
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	fs := flag.NewFlagSet("reddington-worker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.ConfigPath, "config", "", "path to the project's .reddington/config.toml")
	fs.StringVar(&opts.TreeDir, "tree", "", "local checkout to generate candidates from")
	fs.StringVar(&opts.ServerURL, "server", "", "coordinator URL (defaults to the config's server URL)")
	fs.StringVar(&opts.ProjectID, "project-id", "", "override the config's declared project id")
	fs.StringVar(&opts.ContributorID, "contributor", "", "public contributor id recorded in the ledger")
	fs.StringVar(&opts.Generator, "generator", "", "generator to claim (default: permute for a ROM project, flags for a func-bytes project); a func-bytes project may use only flags or author")
	fs.StringVar(&opts.Function, "function", "", "function to work on (func-bytes projects)")
	fs.StringVar(&opts.Target, "target", "", "path of the executable to match (func-bytes projects)")
	fs.BoolVar(&opts.OpenList, "open", false, "the --functions file is the pinned list of open functions (config work.open)")
	fs.StringVar(&opts.SymbolsFile, "symbols", "", "pinned symbol map, outside the tree (when the config names work.symbols)")
	fs.StringVar(&opts.FunctionsFile, "functions", "", "pinned function list, outside the tree (func-bytes projects)")
	fs.StringVar(&opts.SubmissionKey, "submission-key", "", "runtime base64 Ed25519 seed (tests/local only; prefer OS keychain)")
	fs.BoolVar(&opts.Process, "process", false, "after submitting, run the trusted gate and publish an attributed PR")
	fs.StringVar(&opts.ContributorName, "contributor-name", "", "public contributor name for PR attribution")
	fs.StringVar(&opts.ContributorEmail, "contributor-email", "", "public contributor email for PR attribution")
	fs.StringVar(&opts.ContributorLogin, "contributor-login", "", "optional public contributor login")
	fs.StringVar(&opts.Repo, "repo", "", "PR repository as owner/repo")
	fs.StringVar(&opts.Base, "base", "", "PR base branch")
	fs.StringVar(&opts.Head, "head", "", "PR head branch")
	fs.StringVar(&opts.Title, "title", "Reddington: verified match", "PR title")
	fs.StringVar(&opts.ToolchainDir, "toolchain-dir", "", "pinned toolchain directory for the authoritative gate")
	fs.BoolVar(&opts.RealPR, "real-pr", false, "explicit opt-in: open a real PR using a token from the OS keyring")
	fs.StringVar(&opts.PRAPIURL, "pr-api-url", "", "PR host API base URL (required with --real-pr)")
	fs.StringVar(&opts.PRKeyringService, "pr-keyring-service", "reddington", "OS keyring service for the PR token")
	fs.StringVar(&opts.PRKeyringUser, "pr-keyring-user", "pr-token", "OS keyring user for the PR token")
	fs.StringVar(&opts.ContributorKeyFile, "contributor-key-file", "", "file holding the contributor key and id (default $"+keyFileEnv+", else the OS keyring); used when the project requires contributor keys")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments")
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

func main() {
	a := &app{Env: os.Getenv, Keyring: platform.OSKeyring{}}
	ctx := context.Background()
	if err := a.Run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var exit exitError
		if errors.As(err, &exit) {
			os.Exit(exit.code) // the subcommand already said what was wrong
		}
		_, _ = fmt.Fprintln(os.Stderr, "reddington-worker:", err)
		os.Exit(1)
	}
}

func (a *app) Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && (args[0] == "connect" || args[0] == "preflight") {
		lookup := a.Env
		if lookup == nil {
			lookup = os.Getenv
		}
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
	opts, err := parseOptions(args, stderr)
	if err != nil {
		return err
	}
	lookup := a.Env
	if lookup == nil {
		lookup = os.Getenv
	}
	var keys worker.KeySource = worker.ExplicitKey{Seed: opts.SubmissionKey}
	if strings.TrimSpace(opts.SubmissionKey) == "" {
		keys = worker.DefaultKeySource(lookup, a.Keyring)
	}

	res, err := worker.Run(ctx, worker.Options{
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
		Contributors:  contributors(opts, lookup, a.Keyring),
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
	sink, err := verifierSink(serverURL, lookup, a.Client)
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

// prCreator keeps the dry run as the default. A real PR is only possible with
// the explicit --real-pr flag and a token fetched from the OS keyring.
func (a *app) prCreator(opts options, projectID string) (prbot.PRCreator, error) {
	if !opts.RealPR {
		return prbot.DryRunCreator{}, nil
	}
	keyring := a.Keyring
	if keyring == nil {
		keyring = platform.OSKeyring{}
	}
	creator, err := trusted.RealPRCreatorFromKeyring(
		keyring, opts.PRKeyringService, opts.PRKeyringUser, opts.PRAPIURL)
	if err != nil {
		return nil, fmt.Errorf("real PR creation requires --real-pr, --pr-api-url and a keyring token: %w", err)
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
// function, the target and the pinned function list, which the contributor names on the command line.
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
			OpenList: opts.OpenList}
	}
	return sub, nil
}

// verifierSink builds the sink that tells the coordinator which functions the trusted verifier confirmed. It exists only when
// the verifier's seed is in the environment (REDDINGTON_VERIFIER_SEED, base64): a contributor who is not the project's trusted
// verifier has none, and the coordinator would refuse a confirmation they signed with any other key.
func verifierSink(serverURL string, lookup func(string) string, client *http.Client) (trusted.Sink, error) {
	seed := lookup("REDDINGTON_VERIFIER_SEED")
	if seed == "" {
		return nil, nil
	}
	key, err := worker.ParseSeed(seed)
	if err != nil {
		return nil, errors.New("REDDINGTON_VERIFIER_SEED is not a base64 Ed25519 seed")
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
	if !res.Submitted && len(res.Candidates) == 0 {
		if function != "" {
			return head + "no candidates for this function"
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
