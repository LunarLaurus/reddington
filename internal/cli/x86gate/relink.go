package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/relink"
	"reddington/internal/adapters/x86/textlint"
	"reddington/internal/settings"
)

// linkTimeout is the longest one run of the linker may take.
const linkTimeout = 5 * time.Minute

// runRelink links a Borland program again with the project's matched sources in it and compares every byte. It is run
// from the project's folder and reads .reddington/relink.toml.
//
// Exit codes: 0 the program is identical (or, with --only-src, the sources agree); 1 it differs or a source was left out;
// 2 a setup problem, nothing was judged; 3 bad arguments.
func runRelink(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs_ := flag.NewFlagSet("reddington-x86gate relink", flag.ContinueOnError)
	fs_.SetOutput(io.Discard)
	set := settings.New(fs_, settings.ProcessEnv)
	target := set.String(settings.X86Target)
	compilerDir := set.String(settings.X86CompilerDir)
	mode := set.String(settings.X86Runner)
	includes := set.List(settings.X86IncludeDirs)
	out := set.String(settings.X86Out.WithDefault(filepath.Join("build", "relink")))
	jobs := set.Int(settings.X86Jobs.WithDefault("4"))
	onlySource := set.Bool(settings.X86OnlySource)
	none := set.Bool(settings.X86NoSource)
	withLibrary := set.Bool(settings.X86WithLibrary)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "relink: "+err.Error())
	}
	if *target == "" || *compilerDir == "" {
		return usageError(stderr, "relink: --target and --compiler-dir are required")
	}
	if *none && (fs_.NArg() > 0 || *onlySource) {
		return usageError(stderr, "relink: --none takes no source files and makes a link")
	}
	setup := func(err error) int {
		_, _ = fmt.Fprintf(stdout, "SETUP %v\n", err)
		return 2
	}
	root, err := os.Getwd()
	if err != nil {
		return setup(err)
	}
	raw, err := os.ReadFile(filepath.Join(".reddington", "relink.toml"))
	if err != nil {
		return setup(fmt.Errorf("run it from the project's folder, which has .reddington/relink.toml: %w", err))
	}
	config, err := relink.ParseConfig(raw)
	if err != nil {
		return setup(err)
	}
	program, err := os.ReadFile(*target) //nolint:gosec // G304: the program the person named
	if err != nil {
		return setup(err)
	}
	sources, err := relinkSources(root, fs_.Args(), *none)
	if err != nil {
		return usageError(stderr, "relink: "+err.Error())
	}
	include := []string(*includes)
	if len(include) == 0 {
		if info, err := os.Stat("include"); err == nil && info.IsDir() {
			include = []string{"include"}
		}
	}
	tools, err := relinkTools(root, config, *compilerDir, *mode, include, runner)
	if err != nil {
		return setup(err)
	}
	result, err := relink.Run(context.Background(), relink.Options{
		Root: root, Config: config, Target: program, Sources: sources, Named: fs_.NArg() > 0, OnlySource: *onlySource,
		None: *none, WithLibrary: *withLibrary, Out: *out, ConfigDir: "config", Tables: "tables", Jobs: *jobs,
	}, tools)
	if err != nil {
		return setup(err)
	}
	for _, line := range result.Lines {
		_, _ = fmt.Fprintln(stdout, line)
	}
	if !result.OK {
		return 1
	}
	return 0
}

// relinkSources are the files that take part, relative to the project's folder: those named, else every .cpp of src/.
func relinkSources(root string, named []string, none bool) ([]string, error) {
	var out []string
	for _, name := range named {
		full, err := filepath.Abs(name)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(root, full)
		if err != nil || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("%s is not inside the project", name)
		}
		if info, err := os.Stat(full); err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("no such source file: %s", name)
		}
		out = append(out, filepath.ToSlash(rel))
	}
	if len(named) > 0 || none {
		return out, nil
	}
	err := filepath.WalkDir("src", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".cpp") {
			out = append(out, filepath.ToSlash(path))
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	slices.Sort(out)
	return out, err
}

// relinkTools starts the compiler the way the gate does, and the linker beside it.
func relinkTools(root string, config relink.Config, compilerDir, mode string, include []string,
	runner gate.Runner) (relink.Toolset, error) {
	dir, err := filepath.Abs(compilerDir)
	if err != nil {
		return relink.Toolset{}, err
	}
	linker, err := caseless(dir, "BIN", "TLINK32.EXE")
	if err != nil {
		return relink.Toolset{}, err
	}
	libDir, err := caseless(dir, "LIB")
	if err != nil {
		return relink.Toolset{}, err
	}
	inRoot, ok := runner.(gate.DirRunner)
	if !ok {
		return relink.Toolset{}, errors.New("this runner cannot start the linker in its own folder")
	}
	name, first, env := linker, []string(nil), []string(nil)
	linkerLib := libDir
	if mode == "wine" {
		name, first = "wine", []string{gate.WinePath(linker)}
		env = []string{"WINEDEBUG=-all", "WINEPATH=" + gate.WinePath(filepath.Dir(linker))}
		linkerLib = gate.WinePath(libDir)
	}
	addresses := textlint.Range{Low: uint64(config.Areas["code"].Start), High: uint64(config.Areas["bss"].End)}
	return relink.Toolset{
		Compile: func(ctx context.Context, source string) (*object.Object, error) {
			return gate.Compile(ctx, gate.Config{
				Function:    gate.Function{Name: strings.TrimSuffix(filepath.Base(source), ".cpp"), Source: source, Size: 1, Flags: config.DefaultFlags},
				CompilerDir: compilerDir, Runner: mode, IncludeDirs: include, FlagsFromHeader: true,
			}, runner)
		},
		Lint: func(source string) (string, error) {
			return textlint.File(textlint.Options{Root: root, Addresses: addresses}, source)
		},
		Link: func(ctx context.Context, in string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, linkTimeout)
			defer cancel()
			log, err := inRoot.RunIn(ctx, in, name, append(slices.Clone(first), "@link.rsp"), env)
			return string(log), err
		},
		LibDir: libDir, LinkerLibDir: linkerLib,
	}, nil
}

// caseless is a path below dir, each part found whatever the case of its letters.
func caseless(dir string, parts ...string) (string, error) {
	for _, part := range parts {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return "", err
		}
		found := ""
		for _, e := range entries {
			if strings.EqualFold(e.Name(), part) {
				found = e.Name()
				break
			}
		}
		if found == "" {
			return "", fmt.Errorf("%s is not in %s", part, dir)
		}
		dir = filepath.Join(dir, found)
	}
	return dir, nil
}
