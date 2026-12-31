package gate

import (
	"context"
	"fmt"

	"reddington/internal/adapters/x86/pe"
)

// Check runs the whole gate. A source that is not the function (different bytes, function missing, wrong size) is a
// Verdict with Same false and a nil error. A compile failure is a *CompileError, a refused source is a *RefusedError,
// and every other error means the arguments or files were unusable.
func Check(ctx context.Context, cfg Config, run Runner) (Verdict, error) {
	fn, err := resolveOpenSize(cfg.Function)
	if err != nil {
		return Verdict{}, err
	}
	cfg.Function = fn
	cfg.Symbols = scopedSymbols(cfg.Symbols, cfg.Function.Source)
	if cfg.Function.Size < 1 || cfg.Function.Size > MaxFunctionSize {
		return Verdict{}, fmt.Errorf("function size %d is not between 1 and %d", cfg.Function.Size, MaxFunctionSize)
	}
	if isNE(cfg.Target) {
		return check16(ctx, cfg, run)
	}
	img, targetBytes, err := readTarget(cfg.Target, cfg.Function)
	if err != nil {
		return Verdict{}, err
	}
	obj := cfg.prebuilt
	if obj == nil {
		if obj, err = Compile(ctx, cfg, run); err != nil {
			return Verdict{}, err
		}
	}
	if cfg.Function, err = withHeader(cfg.Function); err != nil {
		return Verdict{}, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
	}
	syms := cfg.resolverFor(img)
	v, err := compare(obj, cfg.Function, img, targetBytes, cfg.MaxMasked, syms)
	if cfg.Listing != nil {
		if f, serr := Select(obj, cfg.Function); serr == nil {
			cfg.Listing.fill(targetBytes, f.Bytes, f.Mask, img.Contains)
		}
	}
	if err != nil || v.Same || !cfg.MovedBlocks {
		return v, err
	}
	f, err := Select(obj, cfg.Function)
	if err != nil {
		return v, nil // compare has reported it
	}
	reason, resolved, equal := compareMoved(obj, f, cfg.Function.Address, cfg.Function.Size, img, syms)
	if !equal {
		v.Reason += "; following moved blocks: " + reason
		return v, nil
	}
	return Verdict{Moved: true, Resolved: resolved, Reason: reason}, nil
}

// resolverFor is resolver with the target's import table, so a call through it resolves to its slot.
func (c Config) resolverFor(img *pe.Image) symbolResolver {
	r := c.resolver()
	if slots, err := img.Imports(); err == nil && len(slots) > 0 {
		slots = c.ImportNames.apply(slots)
		r.imports = importAddresses(slots)
		if c.SymbolsFromNames {
			r.thunks = thunkAddresses(img, slots)
		}
	}
	return r
}

// resolver builds the symbol rules of this run: the explicit map, and the name rules of the compiler family that writes the
// configured object format.
func (c Config) resolver() symbolResolver {
	r := symbolResolver{explicit: c.Symbols, fromNames: c.SymbolsFromNames, suggest: c.Suggestions}
	if _, fam, err := profileFor(c.Compiler, c.ObjFormat); err == nil {
		r.names = fam.AddressFromName
		if abs, ok := fam.(absoluteSymbols); ok {
			r.absolute = abs.AbsoluteSymbol
		}
	}
	return r
}
