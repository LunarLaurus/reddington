package gate

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"reddington/internal/adapters/x86/asmsrc"
	"reddington/internal/adapters/x86/family/msc16"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
)

// basedFamily is a compiler family whose sources may declare a based extern, because the gate checks it (see based.go).
type basedFamily interface {
	AllowsBasedExterns() bool
}

// besideC is an assembler family whose program's tree also holds the sources of a C family.
type besideC interface {
	CFamily() msc16.Family
}

// treeBasedExterns says whether the scan of the tree lets a C source declare based externs, in a run of the family fam for
// the program target. It asks what the C sources of that tree are, not what the run compiles: a family that checks based
// externs lets them through, and so does an assembler family for a 16-bit program, whose C sources are those of the 16-bit C
// compiler. Each is checked when the function of its own file is gated.
func treeBasedExterns(fam compilerFamily, target string) bool {
	if b, ok := fam.(basedFamily); ok && b.AllowsBasedExterns() {
		return true
	}
	a, ok := fam.(besideC)
	return ok && a.CFamily().AllowsBasedExterns() && isNE(target)
}

// TreePolicy says which of the era's forms the scan of a tree lets through, file by file.
type TreePolicy struct {
	// BasedExterns lets a source file (not a header) declare based externs in the form of stripBased.
	BasedExterns bool
	// HandWritten says whether the file rel, a slash path under the root of the scan, is the source of functions that are
	// hand written, and so may hold inline assembly. It is asked only of a source file that holds an assembly word. Nil
	// means that no file may.
	HandWritten func(rel string) bool
	// IncludeDirs are the directories, relative to the root, that an #include is searched in after the including file's own.
	IncludeDirs []string
}

// treePolicyFor is the policy for gating cfg.Function under the compiler family fam. A file may hold inline assembly only
// when it is the source of at least one function of the list (or the function itself) and the target's own bytes at the
// address of every function that has it as its source show hand-written code. The list supplies where each function is and
// how long: whether it is hand written comes only from the bytes there. A file that no function names, and a header,
// never may. The target is read once, and only when a source holds inline assembly.
func treePolicyFor(fam compilerFamily, cfg Config) TreePolicy {
	var once sync.Once
	var target targetCode
	owners := map[string][]Function{}
	for _, f := range append(append([]Function(nil), cfg.Functions...), cfg.Function) {
		src := slashClean(f.Source)
		dup := false
		for _, o := range owners[src] {
			dup = dup || o.AddressText == f.AddressText && o.Address == f.Address
		}
		if src != "" && !dup {
			owners[src] = append(owners[src], f)
		}
	}
	return TreePolicy{
		BasedExterns: treeBasedExterns(fam, cfg.Target),
		IncludeDirs:  cfg.IncludeDirs,
		HandWritten: func(rel string) bool {
			fns := owners[rel]
			if len(fns) == 0 {
				return false
			}
			once.Do(func() { target = openTarget(cfg.Target) })
			for _, f := range fns {
				if !target.handWritten(f) {
					return false
				}
			}
			return true
		},
	}
}

func slashClean(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(filepath.ToSlash(p))
}

// targetCode reads the bytes of a function from the target program, 32-bit (PE) or 16-bit (NE).
type targetCode struct {
	read func(Function) ([]byte, error)
	bits int
}

// openTarget opens the target. One that cannot be read gives a targetCode that finds no function hand written.
func openTarget(target string) targetCode {
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the target path is the verifier's own argument; the gate reads it by design
	if err != nil {
		return targetCode{}
	}
	if isNE(target) {
		img, err := ne.Parse(raw)
		if err != nil {
			return targetCode{}
		}
		return targetCode{bits: 16, read: func(fn Function) ([]byte, error) {
			seg, off, err := ParseSegmentOffset(fn.AddressText)
			if err != nil {
				return nil, err
			}
			return img.Bytes(int(seg), int(off), fn.Size)
		}}
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return targetCode{}
	}
	return targetCode{bits: 32, read: func(fn Function) ([]byte, error) { return img.ReadAt(fn.Address, fn.Size) }}
}

// handWritten reports whether the function's bytes in the target show hand-written code (asmsrc.Genuine). A function with no
// size, bytes outside the program, or a target that cannot be read is not hand written.
func (t targetCode) handWritten(fn Function) bool {
	if t.read == nil || fn.Size < 1 {
		return false
	}
	code, err := t.read(fn)
	if err != nil {
		return false
	}
	return len(asmsrc.Genuine(fn.Address, code, t.bits)) > 0
}

// HandWritten reports whether the bytes of fn in the program at target show that a person wrote them in assembly, the
// sign the gate asks for before it accepts assembly.
func HandWritten(target string, fn Function) bool { return openTarget(target).handWritten(fn) }

// isAsmSource reports whether name is a source written wholly in assembly.
func isAsmSource(name string) bool { return strings.EqualFold(path.Ext(slashClean(name)), ".asm") }

// isSourceFile reports whether name has the extension of a source that is not a header.
func isSourceFile(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".c", ".cpp", ".cc", ".cxx":
		return true
	}
	return false
}
