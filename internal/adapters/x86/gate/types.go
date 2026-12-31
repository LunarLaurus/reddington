package gate

import (
	"fmt"
	"strings"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
)

// The values of Config.CompilerKind (--compiler-kind).
const (
	// KindAuto reads what the program is from its hash, then from Anachron-R's markers. It is the default.
	KindAuto = "auto"
	// KindRecompiled says the program is an Anachron-R build, whatever its bytes show.
	KindRecompiled = "recompiled"
	// KindOriginal says the program is the original compiler, whatever its bytes show.
	KindOriginal = "original"
)

// Config is everything one gate run needs.
type Config struct {
	// Target is the path of the PE executable to match.
	Target string
	// Function is the function to match. Its Address must be set (LoadFunctions does that).
	Function Function
	// Functions is the function list the run reads. The gate uses it only to find which functions have a source file as their
	// source: inline assembly is allowed in a file when the target's bytes at every such function show hand-written code. It
	// never says that a function is hand written. A tree whose files name no function in it refuses inline assembly.
	Functions []Function
	// Flags overrides Function.Flags when non-nil; the CLI fills it from .reddington/flags.
	Flags *string
	// CompilerDir is the root of the unpacked compiler.
	CompilerDir string
	// CompilerProgram is the program that runs the compiler, named on the command line (--compiler-program). Empty takes
	// the profile's variable (family.ProgramEnv), then the profile's programs under CompilerDir.
	CompilerProgram string
	// CompilerKind says whether the compiler program is an Anachron-R build: KindRecompiled, KindOriginal, or KindAuto
	// (also the empty string), which reads the program's hash and then its markers. A wrapper script around a recompiled
	// compiler carries no markers, so it needs KindRecompiled. A kind that contradicts a measured program (family.Known) is
	// an error.
	CompilerKind string
	// Runner is "native" (the default) or "wine".
	Runner string
	// ObjFormat is "omf" (Borland, the default) or "coff" (MSVC).
	ObjFormat string
	// Compiler names the compiler profile (family.Profiles), for example "msvc-7.1". Empty uses the default profile of
	// ObjFormat, which runs whatever compiler the directory holds and checks nothing about its version.
	Compiler string
	// IncludeDirs are the project's own include directories, relative to the scratch tree, searched before the compiler's.
	// They come from the operator or the pinned command, never from the patch, and every one must be a plain directory
	// that resolves inside the tree, which ScanTree scans, headers included.
	IncludeDirs []string
	// MaxMasked is how many unresolved fixup-covered bytes a Same verdict may contain.
	MaxMasked int
	// Symbols maps a symbol name to its address in the target. A fixup whose symbol is here is resolved: the value the
	// linker would write is computed and compared with the target. Other fixups are masked.
	Symbols map[string]uint32
	// Imports maps the name an object calls to the import a library defines for it (a 16-bit Windows program calls
	// Windows through these): the far call is resolved when the program relocates the site to the same module and ordinal
	// or name. An entry in Symbols wins.
	Imports map[string]omf.Import
	// ImportNames names what a 32-bit program imports by ordinal (LoadImportDefs); nil leaves those slots unnamed.
	ImportNames ImportNames
	// FlagsFromHeader takes the switch set from the source's header (flags=) when the scratch tree has no .reddington/flags
	// override; the list entry's switches are used only when the header declares none.
	FlagsFromHeader bool
	// SymbolsFromNames resolves a fixup target whose name contains fn_XXXXXXXX or g_XXXXXXXX (eight hex digits) to
	// that address, so the source's own claim about where a call goes is checked. An entry in Symbols wins.
	SymbolsFromNames bool
	// MovedBlocks compares a function that is not Same a second time, by following its blocks to wherever a tool moved them
	// after linking (compareMoved). It never changes Same; an equal function gets Moved. 32-bit programs only.
	MovedBlocks bool
	// Suggestions, when set, collects the address the target implies for each name the symbol map does not hold. It never
	// changes a verdict.
	Suggestions *Suggestions

	// Listing, when set, receives both sides of the comparison as instructions (32-bit targets only). It never changes a
	// verdict, and it is for one Check at a time.
	Listing *Listing

	// Batch is how many compiles of a list RunAll runs from one batch file under wine, so that wine and its command
	// interpreter start once for them; below 2, each compile is run alone. It never changes a verdict: see prebuild.
	Batch int

	// prebuilt, when set, is the object of this function's source, from a batch.
	prebuilt *object.Object

	// lines asks the compiler for line numbers, which do not change the code. Only a search does.
	lines bool
}

// WithLines is cfg asking the compiler for line numbers as well, where the gate knows the switch for it. They change no
// code. The switch is added after the source's own switches are checked, so no source may name it.
func (c Config) WithLines() Config {
	c.lines = true
	return c
}

// Verdict is the result of a comparison.
type Verdict struct {
	// Same is true when every unmasked byte matches and the masked count is within the limit.
	Same bool
	// Moved is true when the function is not Same but runs the same instructions, with every reference resolved and nothing
	// masked, in blocks that lie elsewhere. Only a run with Config.MovedBlocks sets it.
	Moved bool
	// Resolved is the number of fixups whose computed value matched the target.
	Resolved int
	// SelfSegment is the number of references into the module's own segments (a jump table, a constant, a string literal)
	// that were checked against the target.
	SelfSegment int
	// DataBytes is the number of bytes of the module's initialised data (an exception table, a table of pointers) that were
	// compared with the target.
	DataBytes int
	// ZeroBytes is the number of bytes of the module's data, all zero in the object, that lie in the zero-filled tail of a
	// data section of the target (the BSS), where the program holds zeros once loaded. They are not counted in DataBytes.
	ZeroBytes int
	// ZeroBases gives, by segment name, the base the code put each segment at whose bytes were checked in the zero-filled
	// tail. Zeros pin no address, so RunAll requires every SAME function of one source to agree on it.
	ZeroBases map[string]uint32
	// Masked is the number of bytes skipped because an unresolved fixup covers them.
	Masked int
	// FirstDiff is the byte position (inside the function) of the first difference, or nil when there is none.
	FirstDiff *int
	// Reason is one line: what matched, or the first difference.
	Reason string
	// Distance says how far a non-matching function is from the target. It is nil for a match and when the function was not
	// found, so there was nothing to measure.
	Distance *Distance
	// Wrong and Lines guide a search on a 16-bit program: a weight at the offset of each instruction that differs, and
	// where the code of each source line begins, when the compiler was asked for line numbers. Both are nil for a match.
	Wrong map[int]float64 `json:"-"`
	Lines []object.Line   `json:"-"`
	// Inline lists the inline functions the compiler wrote for the file (Borland communals) that a SAME verdict compared
	// with the target and found equal, in the order they were checked. Empty for any other verdict.
	Inline []InlineProof
}

// InlineProof is one inline function the gate found equal to the target while it checked a function that uses it.
type InlineProof struct {
	// Name is the compiler's name for it, for example "@cConnection@$bdtr$qv".
	Name string
	// Address is where the symbol map places it in the target.
	Address uint32
	// Size is the number of bytes compared, all of the compiler's code for it.
	Size int
	// Masked is how many of its bytes a fixup the gate could not resolve covers. Only a proof with none is complete.
	Masked int
}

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

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// reportedError is the first line of a compiler's output that reports an error. A compiler that prints a banner first would
// otherwise hide the reason. Without such a line it is the first line.
func reportedError(s string) string {
	for _, l := range strings.Split(s, "\n") {
		low := strings.ToLower(l)
		if strings.Contains(low, "error ") || strings.Contains(low, "error:") {
			return strings.TrimSpace(l)
		}
	}
	return firstLine(s)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
