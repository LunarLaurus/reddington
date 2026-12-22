// Command reddington-mcp exposes a small stdio JSON-RPC surface for contributors who want to drive Reddington from their
// own agent. The agent can read public state, claim and give back functions and hand in candidates; it cannot verify, obtain
// a PR token or claim match credit. Result rows are signed only when the person starting the bridge passes --submit, with
// the contributor key from their environment or OS keychain, and the key never appears in a tool call.
package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"reddington/internal/config"
	"reddington/internal/mcp"
	"reddington/internal/platform"
	"reddington/internal/treescope"
	"reddington/internal/worker"
)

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
	// target executable, the compiler directory and the pinned function list.
	Submit        bool
	ConfigPath    string
	TreeDir       string
	Target        string
	CompilerDir   string
	FunctionsFile string
	SymbolsFile   string
}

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
		keys = worker.DefaultKeySource(os.Getenv, platform.OSKeyring{})
	}
	return &mcp.HTTPBackend{
		Contributors: &mcp.ContributorStore{Keyring: platform.OSKeyring{}, ServerURL: o.ServerURL},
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
	cfg, err := config.Load(o.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("--config: %w", err)
	}
	return &mcp.Scoring{
		TreeDir: o.TreeDir,
		Base:    func(source string) (map[string][]byte, error) { return treescope.Load(o.TreeDir, source) },
		Scorer: func(_, function string) (mcp.Scorer, error) {
			return worker.NewFuncBytesScorer(cfg, worker.Options{
				Function: function, Target: o.Target, CompilerDir: o.CompilerDir, FunctionsFile: o.FunctionsFile,
				SymbolsFile: o.SymbolsFile,
			})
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

func main() {
	if len(os.Args) > 1 && os.Args[1] == "connect" {
		ctx, stop := connectContext()
		code := runConnect(ctx, os.Args[2:], os.Stdout, os.Stderr, platform.OSKeyring{})
		stop()
		os.Exit(code)
	}
	var opts backendOptions
	flag.StringVar(&opts.ServerURL, "server", "", "Reddington server base URL")
	flag.StringVar(&opts.PublicKey, "key", "", "base64 pinned server public key")
	flag.StringVar(&opts.Identity, "identity", "", "contributor identity (never a token)")
	flag.StringVar(&opts.PriorPath, "priors", "", "optional JSONL prior store")
	flag.StringVar(&opts.OutboxPath, "outbox", "", "optional JSONL candidate outbox")
	flag.IntVar(&opts.RateLimit, "rate-limit", 30, "candidate actions per window")
	flag.IntVar(&opts.RateWindow, "rate-window", 3600, "rate window in seconds")
	flag.BoolVar(&opts.Submit, "submit", false, "let the submit tool score your source and sign the result row with your contributor key (environment or OS keychain)")
	flag.StringVar(&opts.ConfigPath, "config", "", "with --submit: the project's .reddington/config.toml")
	flag.StringVar(&opts.TreeDir, "tree", "", "with --submit: your checkout of the project")
	flag.StringVar(&opts.Target, "target", "", "with --submit: your copy of the target executable")
	flag.StringVar(&opts.CompilerDir, "compiler-dir", "", "with --submit: the unpacked compiler directory")
	flag.StringVar(&opts.SymbolsFile, "symbols", "", "the pinned symbol map, outside the checkout (when the config names work.symbols)")
	flag.StringVar(&opts.FunctionsFile, "functions", "", "with --submit: the pinned function list, outside the checkout")
	flag.Parse()

	backend, err := opts.backend()
	if err != nil {
		fmt.Fprintln(os.Stderr, "reddington-mcp:", err)
		os.Exit(2)
	}
	if err := Run(os.Stdin, os.Stdout, mcp.New(backend, 64*1024)); err != nil {
		fmt.Fprintln(os.Stderr, "reddington-mcp:", err)
		os.Exit(1)
	}
}
