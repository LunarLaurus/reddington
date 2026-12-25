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
	// Compiles that run at once must not share a file name: each has its own temporary directory, and a recompiled one its
	// own working directory too (see isolate).
	_, perDir := run.(DirRunner)
	iso, err := isolate(dir, cfg.Runner, prog.Recompiled, perDir)
	if err != nil {
		return nil, fmt.Errorf("make scratch directory: %w", err)
	}
	if iso.workDir != "" {
		// The program is run from another directory, so a relative path to it would no longer lead to it.
		if prog.Path, err = filepath.Abs(prog.Path); err != nil {
			return nil, fmt.Errorf("compiler program %s: %w", prog.Path, err)
		}
	}
	name, args, env, err := buildCommand(fam, prog, cfg.Runner, cfg.CompilerDir, iso.objArg, fn.Source, flags, cfg.IncludeDirs)
	if err != nil {
		return nil, err
	}
	out, runErr := runCommand(ctx, run, iso, name, args, env)
	if runErr != nil {
		return nil, &CompileError{Output: string(out), Err: runErr}
	}
	objBytes, err := readObject(iso.objPath)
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

// readObject reads the object the compiler was told to write. A compiler recompiled as a native program creates it under
// the DOS name, in capitals, which a case-sensitive file system keeps apart from the name asked for.
func readObject(path string) ([]byte, error) {
	b, err := readRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		upper := filepath.Join(filepath.Dir(path), strings.ToUpper(filepath.Base(path)))
		if other, upperErr := readRegular(upper); upperErr == nil {
			return other, nil
		}
	}
	return b, err
}

// readRegular reads path only when it is a regular file, never through a link. The object is one the compiler wrote into
// the scratch directory; a link there could only have come from the tree, and the gate must not read the tree's file, or
// any file a link names, as compiler output.
func readRegular(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	return os.ReadFile(path) //nolint:gosec // G304: path is made here, inside a private temporary directory
}
