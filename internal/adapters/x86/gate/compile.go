package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/object"
)

// withLineInfo adds the switch for line numbers that the profile's dialect names, when a search asks for them. A
// compiler whose dialect names none is not asked: it is not known to take one.
func withLineInfo(flags []string, prof family.Profile, lines bool) []string {
	line := lift.DialectFor(prof.ID).LineInfo
	// The 16-bit C compiler takes /Zd as well. Its dialect is shared with compilers not known to.
	if line == "" && prof.Family == "msc16" {
		line = "/Zd"
	}
	if lines && line != "" {
		return append(flags, line)
	}
	return flags
}

// Compile validates the configuration, refuses unsafe sources and switches, compiles cfg.Function.Source with the pinned
// compiler and returns the parsed object. The errors are those of Check: *RefusedError, *CompileError, or a plain error
// for unusable arguments and files.
func Compile(ctx context.Context, cfg Config, run Runner) (*object.Object, error) {
	j, err := prepare(cfg, run)
	if err != nil {
		return nil, err
	}
	defer j.remove()
	name, args := j.name, j.args
	if cfg.Runner == "wine" {
		if name, args, err = wineTempBatch(j.dir, j.tmp, j.args, j.expansion); err != nil {
			return nil, err
		}
	}
	out, runErr := runCommand(ctx, run, j.iso, name, args, j.env)
	if runErr != nil {
		return nil, &CompileError{Output: string(out), Err: runErr}
	}
	// Under wine the batch file has preprocessed the source already.
	if e := j.expansion; e != nil && cfg.Runner != "wine" {
		text, runErr := runCommand(ctx, run, j.iso, e.name, e.args, j.env)
		if runErr != nil {
			return nil, &CompileError{Output: string(text), Err: fmt.Errorf("preprocess: %w", runErr)}
		}
		if !e.toFile {
			e.text = text
		}
	}
	return j.object(out)
}

// job is one compile that has passed every check made before the compiler runs, with its scratch directory.
type job struct {
	prof family.Profile
	fam  compilerFamily
	prog program
	iso  isolation
	// dir is the scratch directory and remove takes it away.
	dir    string
	remove func()
	name   string
	args   []string
	env    []string
	// tmp is the temporary directory a wine compile is given.
	tmp string
	// source is the function's source, as the project names it.
	source string
	// expansion preprocesses the source; nil for an assembler.
	expansion *expansion
}

// expansion is the preprocessing run of one compile and what is needed to judge its text.
type expansion struct {
	name string
	args []string
	// toFile is set when the program writes the text to file itself. redirect is the path a wine batch file sends the
	// standard output to when it does not.
	toFile   bool
	file     string
	redirect string
	// text is the captured standard output of a run without wine.
	text []byte
	scan *expandedScan
}

// object reads what the compiler wrote; out is what it printed, for the error when that is nothing usable.
func (j *job) object(out []byte) (*object.Object, error) {
	objBytes, err := readObject(j.iso.objPath)
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: fmt.Errorf("the compiler wrote no object: %w", err)}
	}
	obj, err := j.fam.Parse(objBytes)
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: err}
	}
	if err := checkStamp(j.prof, obj); err != nil {
		return nil, err
	}
	if err := j.checkExpanded(); err != nil {
		return nil, err
	}
	return obj, nil
}

// prepare makes every check of a compile and its scratch directory, and runs nothing. The caller removes the job.
func prepare(cfg Config, run Runner) (prepared *job, err error) {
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
	policy := treePolicyFor(fam, cfg)
	if err := ScanTreeWith(".", policy); err != nil {
		return nil, err
	}
	// A whole source in assembly is inline assembly without the C around it, and is held to the same rule: every function
	// that has it as its source must show hand-written code in the target's own bytes.
	if isAsmSource(fn.Source) && !policy.HandWritten(slashClean(fn.Source)) {
		rule := "an assembly source" + ForcedAsmRule
		return nil, &RefusedError{Token: rule, Detail: fn.Source, Rule: rule}
	}

	if checker, ok := fam.(sourceChecker); ok {
		src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
		if err != nil {
			return nil, fmt.Errorf("read source: %w", err)
		}
		if err := checker.CheckSource(fn.Source, src); err != nil {
			return nil, &RefusedError{Token: err.Error(), Detail: fn.Source}
		}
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

	flags = withLineInfo(flags, prof, cfg.lines)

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
	defer func() {
		if prepared == nil {
			remove()
		}
	}()
	// Compiles that run at once must not share a file name: each has its own temporary directory, and a recompiled one its
	// own working directory too (see isolate).
	_, perDir := run.(DirRunner)
	iso, err := isolate(dir, cfg.Runner, prog.Recompiled, perDir)
	if err != nil {
		return nil, fmt.Errorf("make scratch directory: %w", err)
	}
	source := fn.Source
	if short, ok := fam.(shortNamed); ok && short.ShortNames() {
		if iso, source, err = isolateShort(dir, cfg.Runner, prog.Recompiled, fn.Source); err != nil {
			return nil, fmt.Errorf("make scratch directory: %w", err)
		}
	}
	// An original compiler runs in a directory that holds only what the scan read (see cleanRunDir). A runner that cannot
	// set a directory is a test's stand-in, not a compiler: ExecRunner can.
	if !prog.Recompiled && perDir {
		runDir := filepath.Join(dir, "run")
		if err := cleanRunDir(".", runDir, fn.Source); err != nil {
			return nil, fmt.Errorf("make scratch directory: %w", err)
		}
		iso.workDir = runDir
		// From there a relative path to the compiler's folder would no longer lead to it.
		if cfg.CompilerDir, err = filepath.Abs(cfg.CompilerDir); err != nil {
			return nil, fmt.Errorf("compiler directory %s: %w", cfg.CompilerDir, err)
		}
	}
	if iso.workDir != "" {
		// The program is run from another directory, so a relative path to it would no longer lead to it.
		if prog.Path, err = filepath.Abs(prog.Path); err != nil {
			return nil, fmt.Errorf("compiler program %s: %w", prog.Path, err)
		}
	}
	name, args, env, err := buildCommand(fam, prog, cfg.Runner, cfg.CompilerDir, iso.objArg, source, flags, cfg.IncludeDirs)
	if err != nil {
		return nil, err
	}
	j := &job{prof: prof, fam: fam, prog: prog, iso: iso, dir: dir, remove: remove, name: name, args: args, env: env, source: source}
	if cfg.Runner == "wine" {
		// wine hands the program its prefix's TMP and TEMP, not ours: set them inside wine (see wineTempBatch). The batch
		// file would turn a missing program into the interpreter's "not recognized" (exit 9009), so look for it first.
		st, statErr := os.Stat(prog.Path)
		if statErr == nil && st.IsDir() {
			statErr = errors.New("is a directory")
		}
		if statErr != nil {
			return nil, &CompileError{Err: fmt.Errorf("compiler program %s: %w", prog.Path, statErr)}
		}
		// A recompiled program's TMP is a path on the drive D: that only a native build maps (see isolate), which wine
		// does not have, so wine is given the Z: form of the same directory.
		j.tmp = iso.tmpDir
		if prog.Recompiled {
			j.tmp = WinePath(iso.tmpHost)
		}
	}
	if pp, ok := preprocessorOf(fam); ok {
		if err := j.prepareExpansion(pp, cfg, flags); err != nil {
			return nil, err
		}
	}
	return j, nil
}

// prepareExpansion builds the run that preprocesses the job's source with the compile's switches.
func (j *job) prepareExpansion(pp preprocessor, cfg Config, flags []string) error {
	// In a directory that links the tree's entries the name must be one no tree entry may have.
	name := scratchExpanded
	if j.iso.workDir != "" {
		name = scratchPrefix + scratchExpanded
	}
	file := filepath.Join(filepath.Dir(j.iso.objPath), name)
	out := filepath.Join(filepath.Dir(j.iso.objArg), name)
	_, args, _, err := buildCommand(j.fam, j.prog, cfg.Runner, cfg.CompilerDir, j.iso.objArg, j.source, flags, cfg.IncludeDirs)
	if err != nil {
		return err
	}
	if cfg.Runner == "wine" {
		args = args[1:]
		out = WinePath(out)
	} else {
		out = filepath.ToSlash(out)
	}
	sibling, ppArgs, toFile := pp.Preprocess(j.prog.Recompiled, args, out)
	program := j.prog.Path
	if sibling != "" {
		dir := filepath.Dir(program)
		if found, ok := foldedFile(dir, sibling); ok {
			program = found
		} else {
			program = filepath.Join(dir, sibling)
		}
	}
	e := &expansion{toFile: toFile, file: file}
	if cfg.Runner == "wine" {
		e.args = append([]string{WinePath(program)}, ppArgs...)
		if !toFile {
			abs, err := filepath.Abs(file)
			if err != nil {
				return err
			}
			e.redirect = WinePath(abs)
			if j.iso.workDir != "" {
				e.redirect = out
			}
		}
	} else {
		e.name, e.args = filepath.ToSlash(program), ppArgs
	}
	e.scan = j.expandedScan(cfg)
	j.expansion = e
	return nil
}

// expandedScan says where the files a preprocessed text names are.
func (j *job) expandedScan(cfg Config) *expandedScan {
	s := &expandedScan{workDir: j.iso.workDir, compilerDir: cfg.CompilerDir, prefixed: j.fam.Name() == "borland",
		drives: map[string]string{}, files: map[string][]string{}}
	if cfg.Runner == "wine" {
		s.drives["z:"] = ""
	}
	if j.prog.Recompiled {
		// A recompiled program sees its toolset as drive C: and the directory it runs in as drive D:.
		toolset, err := filepath.Abs(cfg.CompilerDir)
		if err != nil {
			toolset = cfg.CompilerDir
		}
		for _, v := range j.fam.RecompiledEnv(filepath.ToSlash(toolset)) {
			if _, value, ok := strings.Cut(v, "="); ok {
				toolset = value
			}
		}
		s.drives["c:"] = filepath.ToSlash(toolset)
		s.drives["d:"] = "."
	}
	return s
}

// checkExpanded holds the preprocessed source to the word rules. Text that cannot be read refuses the compile.
func (j *job) checkExpanded() error {
	e := j.expansion
	if e == nil {
		return nil
	}
	text := e.text
	if e.toFile || e.redirect != "" {
		raw, err := readObject(e.file)
		if err != nil {
			return &RefusedError{Token: "a source whose preprocessed text could not be read", Detail: j.source}
		}
		text = raw
	}
	return e.scan.check(text, j.source)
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
