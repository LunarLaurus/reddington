package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
)

// Config is everything one gate run needs.
type Config struct {
	// Target is the path of the program to match: an ELF32 MIPS executable or a z64 ROM.
	Target string
	// Function is the function to match, as LoadFunctions returned it.
	Function Function
	// Flags overrides Function.Flags when non-nil; the CLI fills it from .reddington/flags.
	Flags *string
	// Compiler is the compiler's ID (CompilerByID).
	Compiler string
	// CompilerDir is the root of the unpacked compiler.
	CompilerDir string
	// CompilerProgram is the driver, when it is not at its usual place under CompilerDir.
	CompilerProgram string
	// Runner is "native" or "wine"; empty takes the compiler's usual one.
	Runner string
	// IncludeDirs are the project's include directories, relative to the scratch tree. They come from the operator, never
	// from the patch.
	IncludeDirs []string
	// MaxMasked is how many unresolved relocated bytes a Same verdict may contain.
	MaxMasked int
	// Symbols maps a symbol name to its address in the target. "_gp" is the global pointer.
	Symbols map[string]uint32
	// FlagsFromHeader takes the switch set from the source's header (flags=) when there is no override.
	FlagsFromHeader bool
	// SymbolsFromNames resolves a name such as func_80001000_2000 or D_80002000 to the address it states. An entry in
	// Symbols wins.
	SymbolsFromNames bool
}

// Verdict is the result of a comparison.
type Verdict struct {
	// Same is true when every word matches and the masked count is within the limit.
	Same bool
	// Resolved is the number of relocations whose computed value matched the target.
	Resolved int
	// Masked is the number of bytes of relocated fields the gate could not resolve.
	Masked int
	// FirstMasked is the symbol or section of the first such field.
	FirstMasked string
	// FirstDiff is the byte position (inside the function) of the first difference, or nil when there is none.
	FirstDiff *int
	// Reason is one line: what matched, or the first difference.
	Reason string
	// Distance says how far a non-matching function is from the target. It is nil for a match and when the function was
	// not found.
	Distance *Distance
}

// Distance counts what differs in a function that does not match. It holds counts only, never the target's bytes.
type Distance struct {
	// Size is the difference in length, in bytes.
	Size int
	// Words counts words that differ outside a relocated field.
	Words int
	// References counts relocations that resolve to something else than the target holds.
	References int
	// Masked counts relocations the gate could not resolve.
	Masked int
}

// String writes the counts as "size=N words=N refs=N masked=N".
func (d Distance) String() string {
	return fmt.Sprintf("size=%d words=%d refs=%d masked=%d", d.Size, d.Words, d.References, d.Masked)
}

// resolveOpenSize gives an open function the size its source header declares.
func resolveOpenSize(fn Function) (Function, error) {
	if fn.Size != 0 {
		return fn, nil
	}
	if err := checkSourcePath(fn.Source); err != nil {
		return fn, err
	}
	if err := checkInsideTree(fn.Source); err != nil {
		return fn, err
	}
	src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
	if err != nil {
		return fn, fmt.Errorf("read source: %w", err)
	}
	size, found, err := HeaderSize(src)
	switch {
	case err != nil:
		return fn, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
	case !found:
		return fn, &RefusedError{Token: "no size= in the header of an open function", Detail: fn.Source} //nolint:gosec // G101: not a secret
	case size > fn.Gap:
		return fn, &RefusedError{Token: fmt.Sprintf("size=%d over the gap of %d", size, fn.Gap), Detail: fn.Source}
	}
	fn.Size = size
	return fn, nil
}

// Check compiles cfg.Function's source in the current directory and compares the function with the target.
func Check(ctx context.Context, cfg Config, run Runner) (Verdict, error) {
	img, err := LoadImage(cfg.Target)
	if err != nil {
		return Verdict{}, err
	}
	return check(ctx, cfg, img, run)
}

func check(ctx context.Context, cfg Config, img *Image, run Runner) (Verdict, error) {
	if cfg.MaxMasked < 0 {
		return Verdict{}, errors.New("max masked is negative")
	}
	fn, err := resolveOpenSize(cfg.Function)
	if err != nil {
		return Verdict{}, err
	}
	if fn.Size < 4 || fn.Size > MaxFunctionSize || fn.Size%4 != 0 {
		return Verdict{}, fmt.Errorf("function size %d is not a multiple of 4 from 4 to %d", fn.Size, MaxFunctionSize)
	}
	cfg.Function = fn
	target, err := img.Read(fn, fn.Size)
	if err != nil {
		return Verdict{}, err
	}
	comp, err := CompilerByID(cfg.Compiler)
	if err != nil {
		return Verdict{}, err
	}
	if comp.Order != img.Order {
		return Verdict{}, fmt.Errorf("%s writes the other byte order than the target's", comp.ID)
	}
	obj, err := Compile(ctx, cfg, run)
	if err != nil {
		return Verdict{}, err
	}
	f, err := obj.Find(fn.Symbol, fn.Name)
	if err != nil {
		return Verdict{Reason: err.Error()}, nil
	}
	return compare(cfg, fn, f, obj.Order, target)
}

// MaxJobs is the most compiles RunAll runs at once, whatever is asked for.
const MaxJobs = 4

// Result is the outcome of checking one function of a list.
type Result struct {
	// Function is the list entry that was checked.
	Function Function
	// Verdict is the comparison; meaningful only when Err is nil.
	Verdict Verdict
	// Err is a *CompileError, a *RefusedError, or another error for unusable arguments and files.
	Err error
}

// RunAll runs the check for every function of list, each against base (base.Function is replaced). At most jobs checks
// run at once, from 1 to MaxJobs. The results are in list order.
func RunAll(ctx context.Context, base Config, list []Function, jobs int, run Runner) ([]Result, error) {
	img, err := LoadImage(base.Target)
	if err != nil {
		return nil, err
	}
	jobs = min(max(jobs, 1), MaxJobs)
	results := make([]Result, len(list))
	slots := make(chan struct{}, jobs)
	var wg sync.WaitGroup
	for i, fn := range list {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			cfg := base
			cfg.Function = fn
			v, err := check(ctx, cfg, img, run)
			results[i] = Result{Function: fn, Verdict: v, Err: err}
		}()
	}
	wg.Wait()
	return results, nil
}
