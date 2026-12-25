// Package trusted is the privileged half of the contribution loop. It takes a
// submitted result row plus its locally retained candidate, runs the
// authoritative build gate, and only then publishes an attributed PR. The
// default publisher is a dry run: a real PR requires an explicit creator
// supplied by the operator, whose token comes from an OS keyring.
package trusted

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/attribution"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/verify"
)

// ErrNotVerified means the authoritative gate refused the claimed match. No
// PR is created and no result row is forwarded when this is returned.
var ErrNotVerified = errors.New("trusted: match not verified")

// Submission is one claimed row and the local material needed to check it.
// Candidate bodies and identity data stay out of the server wire protocol.
type Submission struct {
	ProjectID     string
	ConfigHash    string
	JobKey        string
	ContributorID string
	Row           protocol.ResultRow
	Candidate     engine.Candidate
	Identity      attribution.Identity
	CreateOptions prbot.CreateOptions
	// FuncBytes is the typed data a func-bytes project's verify command needs. It is required when the config's match
	// gate is func-bytes and ignored otherwise.
	FuncBytes *FuncBytes
}

// FuncBytes is what the verifier needs to repeat the gate for one function: where the function is and which files on the
// verifier's own machine to use. The target's SHA-256 list and the runner come from the config; the lists' SHA-256 come from
// the coordinator's signed manifest (RunData), never from the config; the compiler directory is the toolchain directory
// Process is given.
type FuncBytes struct {
	// Function is the name of the function's entry in the function list.
	Function string
	// Target is the verifier's copy of the executable. Its SHA-256 must be one the config's [target] lists.
	Target string
	// FunctionsFile is the function list, outside the scratch tree.
	FunctionsFile string
	// Symbols is an optional symbol map for the {symbols} placeholder.
	Symbols string
	// OpenList says FunctionsFile is the list of open functions, checked against the manifest's digest of the open list.
	OpenList bool
	// RunData is the base commit and the list digests of the manifest the caller verified before the run (worker.Result
	// carries it). Every list the verification reads must have the digest it serves; a list with none is refused.
	RunData protocol.RunData
}

// Sink receives a row only after it has passed the authoritative gate and a
// PR has been published. It is the trusted-side submission step, not the
// contributor's signed result upload.
type Sink interface {
	Submit(row protocol.ResultRow) error
}

// NopSink is the default: no downstream submission at all.
type NopSink struct{}

func (NopSink) Submit(protocol.ResultRow) error { return nil }

// Result reports the authoritative verdict and the dry-run/real PR reference.
type Result struct {
	Verdict      verify.Verdict
	PR           prbot.CreateResult
	Body         string
	AcceptedRows int
}

// Processor gates and publishes submitted rows.
type Processor struct {
	verifier prbot.Verifier
	creator  prbot.PRCreator
	sink     Sink
}

type Option func(*Processor)

// WithCreator replaces the default dry-run creator. Passing a real HTTP
// creator here is the explicit opt-in for opening a real PR.
func WithCreator(creator prbot.PRCreator) Option {
	return func(p *Processor) {
		if creator != nil {
			p.creator = creator
		}
	}
}

// WithSink installs a downstream result-row sink. A nil sink keeps the
// default no-op behaviour.
func WithSink(sink Sink) Option {
	return func(p *Processor) {
		if sink != nil {
			p.sink = sink
		}
	}
}

// New builds a processor. The creator is always prbot.DryRunCreator unless an
// operator explicitly passes WithCreator.
func New(v *verify.Verifier, opts ...Option) *Processor {
	p := &Processor{verifier: v, creator: prbot.DryRunCreator{}, sink: NopSink{}}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Creator exposes the configured creator so callers can assert a dry run.
func (p *Processor) Creator() prbot.PRCreator {
	if p == nil {
		return nil
	}
	return p.creator
}

// Process runs the authoritative gate, then publishes an attributed PR and
// forwards the row to the sink. A failed gate returns ErrNotVerified with an
// empty PR result and touches neither the creator nor the sink.
func (p *Processor) Process(
	ctx context.Context,
	cfg *config.Config,
	baseDir, toolchainDir string,
	sub Submission,
) (Result, error) {
	if p == nil || p.verifier == nil {
		return Result{}, errors.New("trusted: no verifier")
	}
	if ctx == nil {
		return Result{}, errors.New("trusted: nil context")
	}
	if cfg == nil {
		return Result{}, errors.New("trusted: no project config")
	}
	if sub.ProjectID == "" || sub.ConfigHash == "" || sub.JobKey == "" || sub.Row.Key == "" {
		return Result{}, errors.New("trusted: incomplete submission")
	}
	if sub.Row.Outcome != "match" && sub.Row.Outcome != "verified" {
		return Result{}, errors.New("trusted: submission does not claim a match")
	}
	if len(sub.Candidate.Files) == 0 {
		return Result{}, errors.New("trusted: no candidate patch to verify")
	}
	in := verify.Input{
		ProjectID:        sub.ProjectID,
		ConfigHash:       sub.ConfigHash,
		JobKey:           sub.JobKey,
		RowKey:           sub.Row.Key,
		BaseDir:          baseDir,
		Patch:            sub.Candidate.Files,
		VerifyCommand:    cfg.Build.VerifyCommand,
		ToolchainDir:     toolchainDir,
		ToolchainSHA256:  cfg.Toolchain.CompilerDirSHA256,
		ContributorMatch: true,
	}
	declaredSize := 0
	if cfg.Build.MatchGate == config.MatchGateFuncBytes {
		size, err := fillFuncBytes(&in, cfg, sub.FuncBytes, toolchainDir)
		if err != nil {
			return Result{}, err
		}
		declaredSize = size
	}
	// prbot.Publish verifies again through Prepare. Reuse this exact verdict
	// for the identical input instead of running the real build twice.
	once := &onceVerifier{verifier: p.verifier}
	verdict, err := once.Verify(in)
	if err != nil {
		return Result{Verdict: verdict}, fmt.Errorf("trusted: authoritative gate: %w", err)
	}
	if !verdict.Accepted {
		return Result{Verdict: verdict}, fmt.Errorf("%w: %s", ErrNotVerified, verdict.Reason)
	}

	// Record the exact body the creator receives, for callers that need to
	// inspect attribution without a network round trip.
	recorder := &bodyRecordingCreator{inner: p.creator}
	published, err := prbot.Publish(ctx, prbot.New(once), recorder, in, sub.Identity, sub.CreateOptions)
	if err != nil {
		return Result{Verdict: verdict}, err
	}
	var sinkErr error
	if vs, ok := p.sink.(VerifiedSink); ok && sub.FuncBytes != nil {
		sinkErr = vs.SubmitVerified(sub.ProjectID, sub.ConfigHash, sub.FuncBytes.Function, declaredSize, sub.Row)
	} else {
		sinkErr = p.sink.Submit(sub.Row)
	}
	if err := sinkErr; err != nil {
		return Result{Verdict: verdict, PR: published, Body: recorder.body}, fmt.Errorf("trusted: submit accepted row: %w", err)
	}
	return Result{Verdict: verdict, PR: published, Body: recorder.body, AcceptedRows: 1}, nil
}

type bodyRecordingCreator struct {
	inner prbot.PRCreator
	body  string
}

func (b *bodyRecordingCreator) Create(ctx context.Context, opts prbot.CreateOptions) (prbot.CreateResult, error) {
	b.body = opts.Body
	return b.inner.Create(ctx, opts)
}

// onceVerifier caches one authoritative verdict for one exact input hash. It
// never accepts a different patch or toolchain with a cached positive result.
type onceVerifier struct {
	verifier prbot.Verifier

	mu      sync.Mutex
	hash    string
	done    bool
	verdict verify.Verdict
	err     error
}

func (o *onceVerifier) Verify(in verify.Input) (verify.Verdict, error) {
	hash := verify.InputHash(in)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done && o.hash == hash {
		return o.verdict, o.err
	}
	verdict, err := o.verifier.Verify(in)
	o.hash, o.verdict, o.err, o.done = hash, verdict, err, true
	return verdict, err
}

// RealPRCreatorFromKeyring is the explicit opt-in for real PR creation. The
// token is fetched from the Keyring at call time and is never stored in the
// processor. This package reads no file or environment variable itself: an
// environment or file store is a platform.Keyring the caller supplies.
func RealPRCreatorFromKeyring(keyring platform.Keyring, service, user, baseURL string) (prbot.PRCreator, error) {
	return RealPRCreatorWith(keyring, service, user, baseURL, nil)
}

// RealPRCreatorWith is RealPRCreatorFromKeyring for any Keyring (an environment variable or a file as well as the OS
// store), with tune applied to the creator before it is returned: the HTTP client, the User-Agent. The token is still
// fetched here, from the keyring, and goes nowhere else.
func RealPRCreatorWith(keyring platform.Keyring, service, user, baseURL string, tune func(*prbot.HTTPCreator)) (prbot.PRCreator, error) {
	token, err := prbot.TokenFromKeyring(keyring, service, user)
	if err != nil {
		return nil, err // keyring errors may echo secrets; never wrap their text
	}
	creator, err := prbot.NewHTTPCreator(baseURL, token)
	if err != nil {
		return nil, err
	}
	if tune != nil {
		tune(creator)
	}
	return creator, nil
}

// fillFuncBytes sets the placeholder data of a func-bytes verification: the typed data from the caller, the list digests from
// the verified manifest, the runner from the config, and the toolchain directory as the compiler directory.
// fillFuncBytes fills the function-scoped part of the verify input and returns the function's size as the gate will hold it to:
// the listed size, or for an open function the size its header declares (0 when there is none).
func fillFuncBytes(in *verify.Input, cfg *config.Config, fb *FuncBytes, toolchainDir string) (int, error) {
	if fb == nil || fb.Function == "" || fb.Target == "" || fb.FunctionsFile == "" {
		return 0, errors.New("trusted: a func-bytes project needs the function, the target and the function list to verify a match")
	}
	if cfg.Target == nil || len(cfg.Target.Hashes) == 0 {
		return 0, errors.New("trusted: the func-bytes config pins no [target] sha256")
	}
	runner := cfg.Toolchain.Runner
	if runner == "" {
		runner = "native"
	}
	in.Function, in.Target, in.CompilerDir = fb.Function, fb.Target, toolchainDir
	kind := protocol.ListFunctions
	if fb.OpenList {
		kind = protocol.ListOpen
	}
	// The function's declared source defines the scope of the tree the gate sees. It comes from the list, which the verifier
	// reads and checks against the digest the manifest serves, never from the submission.
	raw, err := gate.ReadPinned(fb.FunctionsFile, "")
	if err == nil {
		err = fb.RunData.CheckList(kind, fb.FunctionsFile, raw)
	}
	if err != nil {
		return 0, fmt.Errorf("trusted: %w", err)
	}
	in.Functions, in.FunctionsSHA256, in.Symbols = fb.FunctionsFile, fb.RunData.Digest(kind), fb.Symbols
	if cfg.Work.Symbols != "" {
		// A config that names a symbol map is never verified without the file, and the file has the served digest.
		if fb.Symbols == "" {
			return 0, errors.New("trusted: the config names a symbol map (work.symbols) but the submission names no symbol file")
		}
		symbols, err := gate.ReadPinned(fb.Symbols, "")
		if err == nil {
			err = fb.RunData.CheckList(protocol.ListSymbols, fb.Symbols, symbols)
		}
		if err != nil {
			return 0, fmt.Errorf("trusted: %w", err)
		}
		in.SymbolsSHA256 = fb.RunData.Symbols
	}
	list, err := gate.ParseFunctions(raw)
	if err != nil {
		return 0, fmt.Errorf("trusted: function list: %w", err)
	}
	fn, err := gate.FindFunction(list, fb.Function)
	if err != nil {
		return 0, fmt.Errorf("trusted: %w", err)
	}
	in.Source = fn.Source
	in.Runner = runner
	in.TargetSHA256 = cfg.Target.AcceptedHashes()
	if fn.Size > 0 {
		return fn.Size, nil
	}
	if size, found, err := gate.HeaderSize(in.Patch[fn.Source]); err == nil && found {
		return size, nil
	}
	return 0, nil
}
