package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/object"
)

// Compile validates the configuration, refuses unsafe sources and switches, compiles cfg.Function.Source with the pinned
// compiler and returns the parsed object. The errors are those of Check: *RefusedError, *CompileError, or a plain error
// for unusable arguments and files.
func Compile(ctx context.Context, cfg Config, run Runner) (*object.Object, error) {
	prof, fam, err := profileFor(cfg.Compiler, cfg.ObjFormat)
	if err != nil {
		return nil, err
	}
	fn := cfg.Function
	if fn.Size < 1 || fn.Size > MaxFunctionSize {
		return nil, fmt.Errorf("function size %d is not between 1 and %d", fn.Size, MaxFunctionSize)
	}
	if cfg.CompilerDir == "" {
		return nil, errors.New("the compiler directory is empty")
	}
	prog, err := programFor(prof, fam, cfg)
	if err != nil {
		return nil, err
	}
	if err := checkRequired(prof, prog, cfg.CompilerDir); err != nil {
		return nil, err
	}
	if cfg.MaxMasked < 0 {
		return nil, fmt.Errorf("max masked %d is negative", cfg.MaxMasked)
	}
	if err := checkSourcePath(fn.Source); err != nil {
		return nil, err
	}
	if err := checkInsideTree(fn.Source); err != nil {
		return nil, err
	}
	// Every source and header the compiler could see is scanned, not just the function's source: a patch may add or
	// replace a header the source includes.
	if err := ScanTree("."); err != nil {
		return nil, err
	}

	flagText := fn.Flags
	switch {
	case cfg.Flags != nil: // the scratch tree's .reddington/flags
		flagText = *cfg.Flags
	case cfg.FlagsFromHeader:
		src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
		if err != nil {
			return nil, fmt.Errorf("read source: %w", err)
		}
		set, found, err := headerFlagsWith(src, fam.CheckSwitches)
		if err != nil {
			return nil, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
		}
		if found {
			flagText = set
		}
	}
	flags := strings.Fields(flagText)
	if tok := ScanForbidden([]byte(flagText)); tok != "" {
		return nil, &RefusedError{Token: tok}
	}
	if err := fam.CheckSwitches(flags); err != nil {
		return nil, err
	}

	if err := checkIncludeDirs(cfg.IncludeDirs); err != nil {
		return nil, err
	}
	// A recompiled compiler sees only the current directory (it maps it to its drive D:), so it writes its object into a
	// directory made there, named by a relative path, and removed afterwards. The tree was scanned above.
	tmpRoot := ""
	if prog.Recompiled {
		tmpRoot = "."
	}
	dir, remove, err := makeScratch(tmpRoot)
	if err != nil {
		return nil, fmt.Errorf("make scratch directory: %w", err)
	}
	defer remove()
	objPath := filepath.Join(dir, "out.obj")
	name, args, env, err := buildCommand(fam, prog, cfg.Runner, cfg.CompilerDir, objPath, fn.Source, flags, cfg.IncludeDirs)
	if err != nil {
		return nil, err
	}
	out, runErr := runCommand(ctx, run, name, args, env)
	if runErr != nil {
		return nil, &CompileError{Output: string(out), Err: runErr}
	}
	objBytes, err := os.ReadFile(objPath) //nolint:gosec // G304: objPath is made here, inside a private temporary directory
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: fmt.Errorf("the compiler wrote no object: %w", err)}
	}
	obj, err := fam.Parse(objBytes)
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: err}
	}
	if err := checkStamp(prof, obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// parseObject reads an object in format ("omf" or "coff") with the reader of the family that writes it.
func parseObject(format string, raw []byte) (*object.Object, error) {
	fam, err := familyFor(format)
	if err != nil {
		return nil, err
	}
	return fam.Parse(raw)
}
