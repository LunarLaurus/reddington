// Package verifier is the command that gates a decomp project's pull requests:
//
//	reddington verifier poll [--real] [settings...]
//	reddington verifier check --base COMMIT --head COMMIT [settings...]
//	reddington verifier block|unblock --state FILE LOGIN
//
// poll answers every open pull request whose head is new, check gates one pair of commits and posts nothing, and block
// and unblock set an author's standing. The forge token stays in this process; the compiler runs in a container that has
// neither the token nor a network. See docs/VERIFIER.md.
package verifier

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"reddington/internal/cliargs"
	"reddington/internal/config"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/prgate"
	"reddington/internal/repoclone"
	"reddington/internal/settings"
	"reddington/internal/verify"
)

// Program is the name the help uses; the one binary sets "reddington verifier" here.
var Program = "reddington-verifier"

const usageText = "usage: reddington verifier poll [--real] | check --base COMMIT --head COMMIT | block LOGIN | unblock LOGIN (see docs/VERIFIER.md)"

// values are the settings of one run.
type values struct {
	repo, remote, branch, config, target, compilerDir, image string
	engine, gateCommand, workDir, state, tokenFile, apiURL   string
	functionsFile, openFile, symbolsFile                     string
	memory, cpus, user, base, head                           string
	real, allowHTTP                                          bool
	jobs                                                     int
	interval, timeout                                        time.Duration
}

func bind(set *settings.Set, v *values) {
	set.StringVar(&v.repo, settings.VerifierRepo)
	set.StringVar(&v.remote, settings.VerifierRemote)
	set.StringVar(&v.branch, settings.VerifierBranch)
	set.StringVar(&v.config, settings.VerifierConfig)
	set.StringVar(&v.target, settings.VerifierTarget)
	set.StringVar(&v.compilerDir, settings.VerifierCompilerDir)
	set.StringVar(&v.image, settings.VerifierImage)
	set.StringVar(&v.engine, settings.VerifierEngine)
	set.StringVar(&v.gateCommand, settings.VerifierGateCommand)
	set.StringVar(&v.workDir, settings.VerifierWorkDir)
	set.StringVar(&v.state, settings.VerifierState)
	set.StringVar(&v.tokenFile, settings.VerifierTokenFile)
	set.StringVar(&v.apiURL, settings.VerifierAPIURL)
	set.StringVar(&v.functionsFile, settings.VerifierFunctionsFile)
	set.StringVar(&v.openFile, settings.VerifierOpenFile)
	set.StringVar(&v.symbolsFile, settings.VerifierSymbolsFile)
	set.StringVar(&v.memory, settings.VerifierMemory)
	set.StringVar(&v.cpus, settings.VerifierCPUs)
	set.StringVar(&v.user, settings.VerifierUser)
	set.StringVar(&v.base, settings.VerifierBase)
	set.StringVar(&v.head, settings.VerifierHead)
	set.BoolVar(&v.real, settings.VerifierReal)
	set.BoolVar(&v.allowHTTP, settings.AllowHTTP)
	set.IntVar(&v.jobs, settings.VerifierJobs)
	set.DurationVar(&v.interval, settings.VerifierInterval)
	set.DurationVar(&v.timeout, settings.VerifierTimeout)
}

// Main runs the command and returns the exit status: 0 done, 1 failed or (for check) refused, 2 bad arguments.
func Main(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return run(ctx, args, settings.ProcessEnv, stdout, stderr)
}

func helpTable() cliargs.HelpTable {
	command := func(name, summary string) func(io.Writer) {
		return cliargs.Command(Program+" "+name+" [flags]", summary, func() {
			fs := flag.NewFlagSet(Program, flag.ContinueOnError)
			var v values
			bind(settings.New(fs, func(string) string { return "" }), &v)
		})
	}
	return cliargs.HelpTable{
		Usage: command("poll|check|block|unblock", "Gate a decomp project's pull requests."),
		Commands: map[string]func(io.Writer){
			"poll":    command("poll", "Answer every open pull request whose head is new. A dry run without --real."),
			"check":   command("check", "Gate --head against --base and print the answer. Posts nothing."),
			"block":   command("block", "Refuse an author's pull requests from now on."),
			"unblock": command("unblock", "Take a block off an author."),
		},
	}
}

func run(ctx context.Context, args []string, lookup settings.Lookup, stdout, stderr io.Writer) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	if len(args) == 0 || !slices.Contains([]string{"poll", "check", "block", "unblock"}, args[0]) {
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	command := args[0]
	fs := flag.NewFlagSet(Program, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, lookup)
	var v values
	bind(set, &v)
	usage := func(err error) int {
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		}
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	if err := set.Parse(args[1:]); err != nil {
		return usage(err)
	}
	if command == "block" || command == "unblock" {
		if fs.NArg() != 1 || v.state == "" {
			return usage(errors.New("block and unblock need --state and one login"))
		}
		return block(v.state, fs.Arg(0), command == "block", stdout, stderr)
	}
	if fs.NArg() != 0 {
		return usage(fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}
	if err := v.validate(command); err != nil {
		return usage(err)
	}
	verifier, err := build(ctx, v, command)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		return 1
	}
	verifier.Log = func(note string) { _, _ = fmt.Fprintln(stderr, note) }
	if command == "check" {
		return check(ctx, verifier, v, stdout, stderr)
	}
	return poll(ctx, verifier, v.interval, stdout, stderr)
}

func (v *values) validate(command string) error {
	need := map[string]string{
		settings.VerifierRemote.Flag: v.remote, settings.VerifierConfig.Flag: v.config, settings.VerifierTarget.Flag: v.target,
		settings.VerifierCompilerDir.Flag: v.compilerDir, settings.VerifierImage.Flag: v.image,
		settings.VerifierWorkDir.Flag: v.workDir,
	}
	if command == "poll" {
		need[settings.VerifierRepo.Flag] = v.repo
		need[settings.VerifierState.Flag] = v.state
		need[settings.VerifierTokenFile.Flag] = v.tokenFile
	} else {
		need[settings.VerifierBase.Flag] = v.base
		need[settings.VerifierHead.Flag] = v.head
	}
	var missing []string
	for name, value := range need {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, "--"+name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	if v.engine != "docker" && v.engine != "podman" {
		return fmt.Errorf("--engine %q is not docker or podman", v.engine)
	}
	return nil
}

// build reads the project's config, holds this host's compiler and target to its pins and puts the verifier together.
func build(ctx context.Context, v values, command string) (*prgate.Verifier, error) {
	cfg, err := config.LoadWith(v.config, config.Options{AllowHTTP: v.allowHTTP})
	if err != nil {
		return nil, err
	}
	gateArgs, err := prgate.GateArgs(cfg.Build.VerifyCommand)
	if err != nil {
		return nil, err
	}
	compilerDir, err := filepath.Abs(v.compilerDir)
	if err != nil {
		return nil, err
	}
	target, err := filepath.Abs(v.target)
	if err != nil {
		return nil, err
	}
	if cfg.Target == nil || len(cfg.Target.Hashes) == 0 {
		return nil, errors.New("the config pins no [target] sha256")
	}
	if err := prgate.CheckTarget(target, cfg.Target.AcceptedHashes()); err != nil {
		return nil, err
	}
	if got := verify.HashDir(compilerDir); got == "" || got != cfg.Toolchain.CompilerDirSHA256 {
		return nil, errors.New("the compiler directory does not have the config's compiler_dir_sha256")
	}
	runner := cfg.Toolchain.Runner
	if runner == "" {
		runner = "native"
	}
	clone, err := repoclone.Open(ctx, filepath.Join(v.workDir, "clone.git"), v.remote,
		repoclone.Options{AllowLocal: command == "check"})
	if err != nil {
		return nil, err
	}
	out := &prgate.Verifier{
		Clone: clone,
		Gater: prgate.Container{Engine: v.engine, Image: v.image, Command: v.gateCommand, CompilerDir: compilerDir, Target: target,
			GateArgs: gateArgs, Runner: runner, WorkDir: filepath.Join(v.workDir, "jobs"), Memory: v.memory, CPUs: v.cpus,
			User: v.user, Jobs: v.jobs, Timeout: v.timeout},
		Repo: v.repo, Branch: v.branch, StatePath: v.state, Real: v.real, Target: target,
		Lists: prgate.Lists{Functions: v.functionsFile, Open: v.openFile, Symbols: v.symbolsFile},
	}
	if command == "poll" {
		// The file keyring refuses a token file that another account can read.
		token, err := platform.FileKeyring{Path: v.tokenFile}.Get("", "")
		if err != nil {
			return nil, err
		}
		host, err := prbot.NewHost(prbot.ForgeGitHub, v.apiURL, token)
		if err != nil {
			return nil, err
		}
		out.Forge = host
	}
	return out, nil
}

func check(ctx context.Context, verifier *prgate.Verifier, v values, stdout, stderr io.Writer) int {
	if err := verifier.Clone.Fetch(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		return 1
	}
	decision, err := verifier.Evaluate(ctx, v.base, v.head)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		return 1
	}
	_, _ = fmt.Fprint(stdout, decision.Comment(v.head))
	if !decision.Passed {
		return 1
	}
	return 0
}

func poll(ctx context.Context, verifier *prgate.Verifier, interval time.Duration, stdout, stderr io.Writer) int {
	for {
		reports, err := verifier.Poll(ctx)
		for _, r := range reports {
			raw, _ := json.Marshal(r)
			_, _ = fmt.Fprintln(stdout, string(raw))
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		}
		if interval <= 0 {
			if err != nil {
				return 1
			}
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(interval):
		}
	}
}

func block(path, login string, blocked bool, stdout, stderr io.Writer) int {
	if err := prgate.SetBlocked(path, login, blocked); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "%s: blocked=%t\n", login, blocked)
	return 0
}
