// Package mcp is the stdio MCP bridge. As a command it exposes a small stdio JSON-RPC surface for contributors who
// want to drive Reddington from their own agent. The agent can read public state, claim and give back functions and
// hand in candidates; it cannot verify, obtain a PR token or claim match credit. Result rows are signed only when the
// person starting the bridge passes --submit, with the contributor key from their environment or OS keychain, and the
// key never appears in a tool call.
package mcp

import (
	"bufio"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"

	"reddington/internal/cliargs"
	"reddington/internal/config"
	"reddington/internal/mcp"
	"reddington/internal/protocol"
	"reddington/internal/settings"
	"reddington/internal/treescope"
	"reddington/internal/worker"
)

// Program is the name the help uses; the one binary sets "reddington mcp" here.
var Program = "reddington-mcp"

type backendOptions struct {
	ServerURL  string
	PublicKey  string
	Identity   string
	PriorPath  string
	OutboxPath string
	RateLimit  int
	RateWindow int
	// Submit lets the submit tool score the agent's source and sign the result row with the contributor key from the
	// environment or the OS keychain. It needs everything the worker scores with: the project config, the checkout, the
	// target executable, the compiler directory and the function list (checked against the served digest on each submit).
	Submit        bool
	ConfigPath    string
	TreeDir       string
	Target        string
	CompilerDir   string
	FunctionsFile string
	SymbolsFile   string
	// AllowHTTP accepts a plain http server.url on a private network in the project config.
	AllowHTTP bool
	// UseKeyring opts in to the OS keyring for the keys; otherwise a key file or the environment is used.
	UseKeyring bool
	// ContributorKeyFile and SubmissionKeyFile are the mode 0600 files that hold the keys.
	ContributorKeyFile, SubmissionKeyFile string
}

// boundOptions is a backendOptions bound to a settings set; parse fills it.
type boundOptions struct {
	options backendOptions
	set     *settings.Set
}

// bindBackendOptions declares the bridge's settings on fs.
func bindBackendOptions(fs *flag.FlagSet, env settings.Lookup) *boundOptions {
	b := &boundOptions{set: settings.New(fs, env)}
	o := &b.options
	b.set.StringVar(&o.ServerURL, settings.ServerURL)
	b.set.StringVar(&o.PublicKey, settings.MCPKey)
	b.set.StringVar(&o.Identity, settings.MCPIdentity)
	b.set.StringVar(&o.PriorPath, settings.MCPPriors)
	b.set.StringVar(&o.OutboxPath, settings.MCPOutbox)
	b.set.IntVar(&o.RateLimit, settings.MCPRateLimit)
	b.set.IntVar(&o.RateWindow, settings.MCPRateWindow)
	b.set.BoolVar(&o.Submit, settings.MCPSubmit)
	b.set.StringVar(&o.ConfigPath, settings.ProjectConfig)
	b.set.StringVar(&o.TreeDir, settings.Tree)
	b.set.StringVar(&o.Target, settings.Target)
	b.set.StringVar(&o.CompilerDir, settings.CompilerDir)
	b.set.StringVar(&o.SymbolsFile, settings.SymbolsFile)
	b.set.StringVar(&o.FunctionsFile, settings.FunctionsFile)
	b.set.BoolVar(&o.AllowHTTP, settings.AllowHTTP)
	b.set.BoolVar(&o.UseKeyring, settings.UseKeyring)
	b.set.StringVar(&o.ContributorKeyFile, settings.ContributorKeyFile)
	b.set.StringVar(&o.SubmissionKeyFile, settings.SubmissionKeyFile)
	return b
}

// parse reads the arguments, then the environment.
func (b *boundOptions) parse(args []string) error { return b.set.Parse(args) }

func (o backendOptions) backend() (*mcp.HTTPBackend, error) {
	if o.Identity == "" {
		return nil, errors.New("identity is required (name or email, never a token)")
	}
	if strings.ContainsAny(o.Identity, "\r\n") {
		return nil, errors.New("identity must be a single line")
	}
	base, err := url.Parse(strings.TrimRight(o.ServerURL, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, errors.New("server URL must be http(s)://host")
	}
	key, err := base64.StdEncoding.DecodeString(o.PublicKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("public key must be base64 of a 32-byte Ed25519 key")
	}
	keyring := withOptIn(nil, o.UseKeyring)
	store := mcpStore(o.ContributorKeyFile, keyring, o.ServerURL)
	var keys mcp.KeySource
	var scoring *mcp.Scoring
	if o.Submit {
		if o.ConfigPath == "" || o.TreeDir == "" || o.Target == "" || o.CompilerDir == "" || o.FunctionsFile == "" {
			return nil, errors.New("--submit needs --config, --tree, --target, --compiler-dir and --functions")
		}
		var err error
		if scoring, err = o.scoring(); err != nil {
			return nil, err
		}
		keys = worker.ConfiguredKeySource(settings.ProcessEnv, o.SubmissionKeyFile, keyring)
	}
	return &mcp.HTTPBackend{
		Contributors: &store,
		ServerURL:    o.ServerURL,
		ServerKey:    key,
		Identity:     o.Identity,
		PriorPath:    o.PriorPath,
		OutboxPath:   o.OutboxPath,
		Limiter:      &mcp.RateLimiter{Max: o.RateLimit, Window: o.RateWindow},
		Keys:         keys,
		Scoring:      scoring,
	}, nil
}

// scoring builds what the submit tool scores with: the checkout and the worker's own scorer, which runs the project's pinned
// verify command, so the bridge judges a candidate exactly as the worker and the trusted verifier do.
func (o backendOptions) scoring() (*mcp.Scoring, error) {
	cfg, err := config.LoadWith(o.ConfigPath, config.Options{AllowHTTP: o.AllowHTTP})
	if err != nil {
		return nil, fmt.Errorf("--config: %w", err)
	}
	return &mcp.Scoring{
		TreeDir: o.TreeDir,
		Base:    func(source string) (map[string][]byte, error) { return treescope.Load(o.TreeDir, source) },
		Scorer: func(_, function string, run protocol.RunData) (mcp.Scorer, error) {
			return worker.NewFuncBytesScorer(cfg, worker.Options{
				Function: function, Target: o.Target, CompilerDir: o.CompilerDir, FunctionsFile: o.FunctionsFile,
				SymbolsFile: o.SymbolsFile,
			}, run)
		},
	}, nil
}

// Run answers newline-delimited requests until stdin closes.
func Run(in io.Reader, out io.Writer, server *mcp.Server) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	writer := bufio.NewWriter(out)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if _, err := fmt.Fprintln(writer, server.HandleLine(line)); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return writer.Flush()
}

// Main runs the bridge, or its connect command, and returns the process exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	if len(args) > 0 && args[0] == "connect" {
		ctx, stop := connectContext()
		defer stop()
		return runConnect(ctx, args[1:], stdout, stderr, nil)
	}
	fs := flag.NewFlagSet(Program, flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := bindBackendOptions(fs, settings.ProcessEnv)
	if err := opts.parse(args); err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington-mcp:", err)
		return 2
	}
	backend, err := opts.options.backend()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington-mcp:", err)
		return 2
	}
	if err := Run(stdin, stdout, mcp.New(backend, 64*1024)); err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington-mcp:", err)
		return 1
	}
	return 0
}
