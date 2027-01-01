package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"reddington/internal/adapters/x86/family"
)

// program is the compiler program one compile runs, and what it was found to be.
type program struct {
	// Path is the program's path on this machine.
	Path string
	// Recompiled is true for an Anachron-R build: it sees the current directory as its drive D: and the compiler
	// directory as C:, so the gate gives it relative paths and names the compiler's own folders on C:.
	Recompiled bool
	// Known is the measured program the file's hash matched, if any.
	Known *family.KnownProgram
	// Source says where the program was named: "--compiler-program", the variable's name, or "the profile".
	Source string
}

// programFor returns the program that runs prof's compiler. --compiler-program wins, then the profile's variable
// (family.ProgramEnv), then the first of the profile's programs (or the family's) that the compiler directory holds. A
// program that is named and missing is an error. When the compiler directory holds none of the profile's programs the first
// is returned as the family takes it to be, and running it fails and names it.
func programFor(prof family.Profile, fam compilerFamily, cfg Config) (program, error) {
	kind, err := parseKind(cfg.CompilerKind)
	if err != nil {
		return program{}, err
	}
	named, source := cfg.CompilerProgram, "--compiler-program"
	if named == "" {
		source = family.ProgramEnv(prof.ID)
		named = os.Getenv(source)
	}
	if named != "" {
		info, err := os.Stat(named) //nolint:gosec // G703: the operator names the compiler program; that is the input
		if err != nil || info.IsDir() {
			return program{}, fmt.Errorf("compiler profile %q: %s names %s, which is not a file", prof.ID, source, named)
		}
		return identify(prof, named, source, kind)
	}
	candidates := prof.Programs
	if len(candidates) == 0 {
		candidates = fam.Programs()
	}
	if len(candidates) == 0 {
		return program{}, fmt.Errorf("compiler profile %q names no program: give --compiler-program or set %s", prof.ID,
			family.ProgramEnv(prof.ID))
	}
	for _, c := range candidates {
		if p, ok := foldedFile(cfg.CompilerDir, c.Path); ok {
			return identify(prof, p, "the profile", kind)
		}
	}
	first := candidates[0]
	recompiled := first.Recompiled
	if kind != KindAuto {
		recompiled = kind == KindRecompiled
	}
	return program{Path: filepath.Join(cfg.CompilerDir, filepath.FromSlash(first.Path)), Recompiled: recompiled,
		Source: "the profile"}, nil
}

// parseKind checks Config.CompilerKind and returns it with the empty string read as KindAuto.
func parseKind(kind string) (string, error) {
	switch kind {
	case "", KindAuto:
		return KindAuto, nil
	case KindRecompiled, KindOriginal:
		return kind, nil
	}
	return "", fmt.Errorf("compiler kind %q is not %s, %s or %s", kind, KindAuto, KindRecompiled, KindOriginal)
}

// kindName is the kind a measured program's Recompiled flag stands for.
func kindName(recompiled bool) string {
	if recompiled {
		return KindRecompiled
	}
	return KindOriginal
}

// identify reads the program file and decides what it is: by its hash when it is a measured program, else by
// Anachron-R's markers, unless kind (KindRecompiled or KindOriginal) says what it is; a kind that contradicts the measured
// program is refused. A measured program of another family, or of another profile than a versioned one asked for, is
// refused, because its objects would be judged against the wrong compiler.
func identify(prof family.Profile, p, source, kind string) (program, error) {
	sha, recompiled, err := readProgram(p)
	if err != nil {
		return program{}, fmt.Errorf("compiler profile %q: read %s: %w", prof.ID, p, err)
	}
	prog := program{Path: p, Recompiled: recompiled, Source: source}
	if k, ok := family.LookupKnown(sha); ok {
		if k.Family != prof.Family {
			return program{}, fmt.Errorf("compiler profile %q is family %s, but %s (from %s) is a %s compiler: %s", prof.ID,
				prof.Family, p, source, k.Family, k.Note)
		}
		if k.Profile != "" && !prof.Default && k.Profile != prof.ID {
			return program{}, fmt.Errorf("compiler profile %q was asked for, but %s (from %s) is %s: %s", prof.ID, p, source,
				k.Profile, k.Note)
		}
		if kind != KindAuto && (kind == KindRecompiled) != k.Recompiled {
			return program{}, fmt.Errorf("compiler profile %q: --compiler-kind %s, but %s (from %s) was measured as %s: %s",
				prof.ID, kind, p, source, kindName(k.Recompiled), k.Note)
		}
		prog.Recompiled, prog.Known = k.Recompiled, &k
	} else if kind != KindAuto {
		prog.Recompiled = kind == KindRecompiled
	}
	return prog, nil
}

// programCache remembers what a program file was found to be, keyed by its path, size and modification time, so that a
// run of hundreds of functions reads each compiler once.
var programCache sync.Map

type programKey struct {
	path string
	size int64
	mod  time.Time
}

type programFacts struct {
	sha        string
	recompiled bool
}

// readProgram returns the file's SHA-256 and whether it carries Anachron-R's markers.
func readProgram(p string) (string, bool, error) {
	info, err := os.Stat(p) //nolint:gosec // G703: the compiler program the operator or the profile named
	if err != nil {
		return "", false, err
	}
	key := programKey{p, info.Size(), info.ModTime()}
	if f, ok := programCache.Load(key); ok {
		if facts, ok := f.(programFacts); ok {
			return facts.sha, facts.recompiled, nil
		}
	}
	raw, err := os.ReadFile(p) //nolint:gosec // G304: the operator names the compiler program; it is read, not run, here
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256(raw)
	facts := programFacts{hex.EncodeToString(sum[:]), family.LooksRecompiled(raw)}
	programCache.Store(key, facts)
	return facts.sha, facts.recompiled, nil
}

// foldedFile finds rel (forward slashes) under root without regard to case, as foldedDir does for directories.
func foldedFile(root, rel string) (string, bool) {
	dir, name := path.Split(rel)
	d, err := foldedDir(root, dir)
	if err != nil {
		return "", false
	}
	entries, err := os.ReadDir(d)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), name) && !isFolder(d, e) {
			return filepath.Join(d, e.Name()), true
		}
	}
	return "", false
}
