package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"reddington/internal/adapters/mips/elfobj"
)

// maxObject is the largest object the gate reads.
const maxObject = 16 << 20

// CompileError reports that the compiler failed, or wrote no usable object.
type CompileError struct {
	// Output is what the compiler printed.
	Output string
	// Err is the underlying fault.
	Err error
}

func (e *CompileError) Error() string {
	return fmt.Sprintf("compile failed: %v: %s", e.Err, reportedError(e.Output))
}

// Unwrap returns the underlying fault.
func (e *CompileError) Unwrap() error { return e.Err }

// reportedError is the first line of a compiler's output that reports an error, else its first line.
func reportedError(s string) string {
	first := ""
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if low := strings.ToLower(l); strings.Contains(low, "error ") || strings.Contains(low, "error:") {
			return l
		}
		if first == "" {
			first = l
		}
	}
	return first
}

// Compile scans the function's source and its headers, preprocesses them in a copy that holds nothing else, checks the
// expanded text, compiles that text and reads the object.
func Compile(ctx context.Context, cfg Config, run Runner) (*elfobj.Object, error) {
	comp, err := CompilerByID(cfg.Compiler)
	if err != nil {
		return nil, err
	}
	fn := cfg.Function
	if cfg.CompilerDir == "" && cfg.CompilerProgram == "" {
		return nil, errors.New("the compiler directory is empty")
	}
	if err := checkSourcePath(fn.Source); err != nil {
		return nil, err
	}
	if err := checkInsideTree(fn.Source); err != nil {
		return nil, err
	}
	for _, d := range cfg.IncludeDirs {
		if err := checkSourcePath(d); err != nil {
			return nil, fmt.Errorf("include directory: %w", err)
		}
		if err := checkInsideTree(d); err != nil {
			return nil, fmt.Errorf("include directory: %w", err)
		}
	}
	// An assembler source, or one already preprocessed, would be built from instructions the scan does not know.
	switch filepath.Ext(fn.Source) {
	case ".c", ".cc", ".cpp", ".cxx":
	default:
		return nil, &RefusedError{Token: "a source that is not C or C++", Detail: fn.Source}
	}
	// The source and every header it can include are scanned: a patch may add or replace a header.
	files, err := ScanCompile(fn.Source, cfg.IncludeDirs, comp.pragmas)
	if err != nil {
		return nil, err
	}
	src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
	if err != nil {
		return nil, fmt.Errorf("read source: %w", err)
	}
	flagText := fn.Flags
	switch {
	case cfg.Flags != nil:
		flagText = *cfg.Flags
	case cfg.FlagsFromHeader:
		set, found, err := headerFlags(src, comp.CheckSwitches)
		if err != nil {
			return nil, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
		}
		if found {
			flagText = set
		}
	}
	if _, why := scanText([]byte(flagText), nil); why != "" {
		return nil, &RefusedError{Token: why, Detail: "the switch set"}
	}
	flags := strings.Fields(flagText)
	if err := comp.CheckSwitches(flags); err != nil {
		return nil, err
	}

	program := cfg.CompilerProgram
	if program == "" {
		program = filepath.Join(cfg.CompilerDir, filepath.FromSlash(comp.Program))
	}
	if program, err = filepath.Abs(program); err != nil {
		return nil, fmt.Errorf("compiler program: %w", err)
	}
	if st, err := os.Stat(program); err != nil || st.IsDir() {
		return nil, fmt.Errorf("compiler program %s is not a file", program)
	}
	dir, err := os.MkdirTemp("", "mipsgate-")
	if err != nil {
		return nil, fmt.Errorf("make scratch directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	object := filepath.Join(dir, "out.o")
	tree := filepath.Join(dir, "tree")
	if comp.plainPreprocessor && slices.Contains(flags, "-Xcpluscomm") {
		for name, raw := range files {
			files[name] = stripLineComments(raw)
		}
	}
	if err := writeTree(tree, files, cfg.IncludeDirs); err != nil {
		return nil, err
	}

	mode := cfg.Runner
	if mode == "" {
		mode = comp.Runner
	}
	if mode != "native" && mode != "wine" {
		return nil, fmt.Errorf("runner %q is not native or wine", mode)
	}
	expanded, _, err := preprocess(ctx, run, unit{comp: comp, mode: mode, program: program, source: fn.Source, flags: flags,
		includes: cfg.IncludeDirs, tree: tree, scratch: dir})
	if err != nil {
		return nil, err
	}
	// The preprocessed text needs no include directory, and the scratch directory holds no file it could name.
	path := hostPath(mode)
	name, args := hosted(mode, program, append(append([]string{"-c"}, flags...), "-o", path(object), path(expanded)))
	out, err := run.RunIn(ctx, dir, name, args, []string{"TMPDIR=" + dir})
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: err}
	}
	raw, err := readRegular(object)
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: fmt.Errorf("the compiler wrote no object: %w", err)}
	}
	obj, err := elfobj.Read(raw)
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: err}
	}
	if obj.Order != comp.Order {
		return nil, &CompileError{Err: fmt.Errorf("the object's byte order is not %s's: check --compiler", comp.ID)}
	}
	return obj, nil
}

// hostPath writes a path the way the compiler expects it: under wine, as a Windows program does.
func hostPath(mode string) func(string) string {
	if mode == "wine" {
		return WinePath
	}
	return filepath.ToSlash
}

// hosted is the program and arguments that run the compiler under the runner.
func hosted(mode, program string, args []string) (string, []string) {
	if mode == "wine" {
		return "wine", append([]string{WinePath(program)}, args...)
	}
	return filepath.ToSlash(program), args
}

// readRegular reads path only when it is a regular file of a sensible size, never through a link.
func readRegular(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxObject {
		return nil, fmt.Errorf("%s is not a regular file of a sensible size", filepath.Base(path))
	}
	return os.ReadFile(path) //nolint:gosec // G304: path is made here, inside a private temporary directory
}
