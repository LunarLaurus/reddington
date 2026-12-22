// Package gate decides whether one candidate source file reproduces one function of a target executable.
//
// It compiles the source with a pinned compiler into an object file, reads the object, finds the function's bytes,
// masks the bytes a fixup covers, and compares the rest with the target's bytes at the function's address over the whole
// declared size.
package gate

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/coff"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
	"reddington/internal/adapters/x86/pe"
)

// Config is everything one gate run needs.
type Config struct {
	// Target is the path of the PE executable to match.
	Target string
	// Function is the function to match. Its Address must be set (LoadFunctions does that).
	Function Function
	// Flags overrides Function.Flags when non-nil; the CLI fills it from .reddington/flags.
	Flags *string
	// CompilerDir is the root of the unpacked compiler.
	CompilerDir string
	// Runner is "native" (the default) or "wine".
	Runner string
	// ObjFormat is "omf" (Borland, the default) or "coff" (MSVC).
	ObjFormat string
	// IncludeDirs are the project's own include directories, relative to the scratch tree, searched before the compiler's.
	// They come from the operator or the pinned command, never from the patch, and every one must be a plain directory
	// that resolves inside the tree, which ScanTree scans, headers included.
	IncludeDirs []string
	// MaxMasked is how many unresolved fixup-covered bytes a Same verdict may contain.
	MaxMasked int
	// Symbols maps a symbol name to its address in the target. A fixup whose symbol is here is resolved: the value the
	// linker would write is computed and compared with the target. Other fixups are masked.
	Symbols map[string]uint32
	// FlagsFromHeader takes the switch set from the source's header (flags=) when the scratch tree has no .reddington/flags
	// override; the list entry's switches are used only when the header declares none.
	FlagsFromHeader bool
	// SymbolsFromNames resolves a fixup target whose name contains fn_XXXXXXXX or g_XXXXXXXX (eight hex digits) to
	// that address, so the source's own claim about where a call goes is checked. An entry in Symbols wins.
	SymbolsFromNames bool
}

// Verdict is the result of a comparison.
type Verdict struct {
	// Same is true when every unmasked byte matches and the masked count is within the limit.
	Same bool
	// Resolved is the number of fixups whose computed value matched the target.
	Resolved int
	// SelfSegment is the number of references into the module's own segments (a jump table, a constant, a string literal)
	// that were checked against the target.
	SelfSegment int
	// DataBytes is the number of bytes of the module's initialised data (an exception table, a table of pointers) that were
	// compared with the target.
	DataBytes int
	// Masked is the number of bytes skipped because an unresolved fixup covers them.
	Masked int
	// FirstDiff is the byte position (inside the function) of the first difference, or nil when there is none.
	FirstDiff *int
	// Reason is one line: what matched, or the first difference.
	Reason string
	// Distance says how far a non-matching function is from the target. It is nil for a match and when the function was not
	// found, so there was nothing to measure.
	Distance *Distance
}

// CompileError reports that the compiler failed, or wrote no usable object.
type CompileError struct {
	// Output is what the compiler printed.
	Output string
	// Err is the underlying fault.
	Err error
}

func (e *CompileError) Error() string {
	return fmt.Sprintf("compile failed: %v: %s", e.Err, firstLine(e.Output))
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

// Check runs the whole gate. A source that is not the function (different bytes, function missing, wrong size) is a
// Verdict with Same false and a nil error. A compile failure is a *CompileError, a refused source is a *RefusedError,
// and every other error means the arguments or files were unusable.
func Check(ctx context.Context, cfg Config, run Runner) (Verdict, error) {
	fn, err := resolveOpenSize(cfg.Function)
	if err != nil {
		return Verdict{}, err
	}
	cfg.Function = fn
	if cfg.Function.Size < 1 || cfg.Function.Size > MaxFunctionSize {
		return Verdict{}, fmt.Errorf("function size %d is not between 1 and %d", cfg.Function.Size, MaxFunctionSize)
	}
	img, targetBytes, err := readTarget(cfg.Target, cfg.Function)
	if err != nil {
		return Verdict{}, err
	}
	obj, err := Compile(ctx, cfg, run)
	if err != nil {
		return Verdict{}, err
	}
	if cfg.Function, err = withHeader(cfg.Function); err != nil {
		return Verdict{}, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
	}
	return compare(obj, cfg.Function, img, targetBytes, cfg.MaxMasked, cfg.resolver())
}

func (c Config) resolver() symbolResolver {
	return symbolResolver{explicit: c.Symbols, fromNames: c.SymbolsFromNames}
}

// Compile validates the configuration, refuses unsafe sources and switches, compiles cfg.Function.Source with the pinned
// compiler and returns the parsed object. The errors are those of Check: *RefusedError, *CompileError, or a plain error
// for unusable arguments and files.
func Compile(ctx context.Context, cfg Config, run Runner) (*object.Object, error) {
	fam, ok := families[orDefault(cfg.ObjFormat, "omf")]
	if !ok {
		return nil, fmt.Errorf("object format %q is not omf or coff", cfg.ObjFormat)
	}
	fn := cfg.Function
	if fn.Size < 1 || fn.Size > MaxFunctionSize {
		return nil, fmt.Errorf("function size %d is not between 1 and %d", fn.Size, MaxFunctionSize)
	}
	if cfg.CompilerDir == "" {
		return nil, errors.New("the compiler directory is empty")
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
		set, found, err := HeaderFlags(src, fam.objFormat)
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
	if err := checkFlags(fam, flags); err != nil {
		return nil, err
	}

	if err := checkIncludeDirs(cfg.IncludeDirs); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "x86gate-")
	if err != nil {
		return nil, fmt.Errorf("make scratch directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	objPath := filepath.Join(dir, "out.obj")
	name, args, err := buildCommand(fam, cfg.Runner, cfg.CompilerDir, objPath, fn.Source, flags, cfg.IncludeDirs)
	if err != nil {
		return nil, err
	}
	out, runErr := run.Run(ctx, name, args)
	if runErr != nil {
		return nil, &CompileError{Output: string(out), Err: runErr}
	}
	objBytes, err := os.ReadFile(objPath) //nolint:gosec // G304: objPath is made here, inside a private temporary directory
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: fmt.Errorf("the compiler wrote no object: %w", err)}
	}
	obj, err := parseObject(fam.objFormat, objBytes)
	if err != nil {
		return nil, &CompileError{Output: string(out), Err: err}
	}
	return obj, nil
}

// addressSpelledSymbol is a list entry's symbol that names the function by its address, as every generated list does.
var addressSpelledSymbol = regexp.MustCompile(`^fn_[0-9a-fA-F]{8}$`)

// withHeader records what fn's own header line says: where it stands among the headers of its source file, and how many bytes
// of the file's unnamed code the compiler's symbol holds behind it. Compile has already checked that the source lies inside
// the scratch tree, so reading it again here reads the same file. A source that cannot be read, or has no header for the
// address, leaves both unknown; a behind= that is not a plain number is an error.
func withHeader(fn Function) (Function, error) {
	src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
	if err != nil {
		return fn, nil
	}
	if index, total, found := HeaderOrdinal(src, fn.Address); found {
		fn.Ordinal, fn.Total = index, total
	}
	behind, found, err := HeaderBehind(src, fn.Address)
	if err != nil {
		return fn, err
	}
	if found {
		fn.Behind = behind
	}
	return fn, nil
}

// Select finds the function fn describes in the object: its Symbol, else its Name, else the object's only function. A symbol spelled
// fn_XXXXXXXX that is not in the object also gives the object's only function (see addressSpelledSymbol).
func Select(obj *object.Object, fn Function) (object.Function, error) {
	symbol := fn.Symbol
	if symbol == "" {
		symbol = fn.Name
	}
	f, err := obj.Find(symbol)
	if errors.Is(err, object.ErrNotFound) && (fn.Symbol == "" || addressSpelledSymbol.MatchString(fn.Symbol)) {
		// No symbol was declared, or the symbol is spelled with the address (fn_XXXXXXXX) and the compiler gave the function another
		// name, as it does for a destructor or a constructor: a source file that defines exactly one function is that function.
		// Two or more, or none, stay refused; the error says how many there were.
		if all, lerr := obj.Functions(); lerr == nil && len(all) == 1 {
			return all[0], nil
		}
	}
	if errors.Is(err, object.ErrNotFound) && fn.Symbol == "" && fn.Ordinal > 0 && fn.Total > 1 {
		// A class member in a whole-file module has no declared symbol, and the compiler's own name for it is not one the list
		// can know. The file holds one header per function in address order, which is the order the compiler writes its
		// functions, so the function at the header's position is the one. Only when the counts agree: a file whose headers and
		// object disagree is never guessed at.
		all, lerr := obj.Functions()
		switch {
		case lerr != nil:
			return f, err
		case len(all) != fn.Total:
			return f, fmt.Errorf("the source has %d function headers but the object defines %d functions, so the function at "+
				"position %d cannot be picked by position", fn.Total, len(all), fn.Ordinal)
		}
		return all[fn.Ordinal-1], nil
	}
	return f, err
}

// Unresolved is a fixup Patch could not resolve: its bytes are left as the compiler wrote them.
type Unresolved struct {
	// Offset is the fixup's position inside the function.
	Offset int
	// Symbol is the fixup's target name; empty when the target has no name.
	Symbol string
	// Width is the number of bytes the fixup covers.
	Width int
}

// Patch returns a copy of the function's bytes with every resolvable fixup replaced by the value the linker would write
// for a function placed at address, using the same symbol rules as the comparison (cfg.Symbols, then the names when
// cfg.SymbolsFromNames). Fixups that cannot be resolved are listed and their bytes are left unchanged.
func Patch(f object.Function, address uint32, cfg Config) ([]byte, []Unresolved) {
	out := append([]byte(nil), f.Bytes...)
	var unresolved []Unresolved
	r := cfg.resolver()
	for _, fx := range f.Fixups {
		addr, known := r.resolve(fx.Symbol)
		if fx.Symbol == "" || !known || fx.Width != 4 {
			unresolved = append(unresolved, Unresolved{Offset: int(fx.Offset), Symbol: fx.Symbol, Width: fx.Width})
			continue
		}
		binary.LittleEndian.PutUint32(out[fx.Offset:], fixupValue(fx, f.Bytes, address, addr))
	}
	return out, unresolved
}

// fixupValue is the 32-bit value the linker writes for fx when its target is at addr and the function is at address:
// the target plus the addend (the bytes the compiler left plus any displacement), made relative to the end of the field
// for a call or jump.
func fixupValue(fx object.Fixup, code []byte, address, addr uint32) uint32 {
	v := addr + binary.LittleEndian.Uint32(code[fx.Offset:]) + fx.Displacement
	if fx.Relative {
		v -= address + fx.Offset + 4
	}
	return v
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// readTarget opens the target image and returns it with the function's bytes.
func readTarget(target string, fn Function) (*pe.Image, []byte, error) {
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the target path is the verifier's own argument; the gate reads it by design
	if err != nil {
		return nil, nil, fmt.Errorf("read target: %w", err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("target %s: %w", filepath.Base(target), err)
	}
	b, err := img.ReadAt(fn.Address, fn.Size)
	if err != nil {
		return nil, nil, fmt.Errorf("target bytes: %w", err)
	}
	return img, b, nil
}

// endsInRet reports whether code ends in a ret instruction: c3, or c2 followed by a 16-bit count. Borland compiles a function
// to a single shared epilogue, so a function that really ends at a declared size ends in a ret there.
func endsInRet(code []byte) bool {
	n := len(code)
	return (n >= 1 && code[n-1] == 0xc3) || (n >= 3 && code[n-3] == 0xc2)
}

// resolveOpenSize gives an open function (a gap and no size) the size its source header declares. It refuses a source with no
// size=, with a bad one, or with one larger than the gap. A matched function keeps its listed size.
func resolveOpenSize(fn Function) (Function, error) {
	if fn.Size > 0 || fn.Gap == 0 {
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
	if err != nil {
		return fn, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
	}
	if !found {
		return fn, &RefusedError{Token: "a source header with no size=: an open function declares its size there"}
	}
	if size > fn.Gap {
		return fn, &RefusedError{Token: fmt.Sprintf("a declared size of %d, larger than the gap of %d to the next function", size, fn.Gap)}
	}
	fn.Size = size
	return fn, nil
}

func parseObject(format string, raw []byte) (*object.Object, error) {
	if format == "coff" {
		return coff.Parse(raw)
	}
	return omf.Parse(raw)
}

// compare finds the function in obj and compares it with the target's bytes.
func compare(obj *object.Object, fn Function, img imageReader, target []byte, maxMasked int, syms symbolResolver) (Verdict, error) {
	f, err := Select(obj, fn)
	if err != nil {
		if errors.Is(err, object.ErrNotFound) || errors.Is(err, object.ErrAmbiguous) {
			return Verdict{Reason: err.Error()}, nil
		}
		return Verdict{}, &CompileError{Err: err}
	}
	// A header may declare that the compiler's symbol holds the file's own unnamed code after the function. The whole extent is
	// then compared, so those bytes are verified against the target and not trusted.
	declared := fn.Size + fn.Behind
	if fn.Behind > 0 && len(f.Bytes) == declared {
		extended, rerr := img.ReadAt(fn.Address, declared)
		if rerr != nil {
			return Verdict{}, fmt.Errorf("read the target bytes behind the function: %w", rerr)
		}
		fn.Size, target = declared, extended
	}
	measured := Measure(f.Bytes, f.Mask, target, img.Contains)
	miss := func(v Verdict) (Verdict, error) {
		v.Distance = &measured
		return v, nil
	}
	if len(f.Bytes) != fn.Size {
		note := ""
		if fn.Behind > 0 {
			note = fmt.Sprintf(" (the header declares %d bytes behind the function)", fn.Behind)
		}
		return miss(Verdict{Reason: fmt.Sprintf("size differs: the object's function %q is %d bytes, declared %d%s",
			f.Name, len(f.Bytes), declared, note)})
	}
	if fn.Gap > fn.Size && !endsInRet(f.Bytes) && !endsInRetBeforeOwnData(obj, f) {
		// A declared size short of the gap must be the function's real end: a candidate that equals only the first bytes of
		// a longer function stops before its ret.
		return miss(Verdict{Reason: fmt.Sprintf("the function does not end in ret at size %d", fn.Size)})
	}
	// Resolve the fixups whose symbol the map knows: the bytes they cover are checked against the value the linker would
	// write, so a call to the wrong function is a mismatch and not a masked byte.
	resolvedByte := make([]bool, len(f.Bytes))
	resolved := 0
	var fixupFault string
	faultAt := -1
	selfSegment, dataBytes, tableMasked := 0, 0, 0
	tables := newDataTables()
	inline := tables.inline
	for _, fx := range f.Fixups {
		addr, known := syms.resolve(fx.Symbol)
		if fx.Symbol == "" || !known || fx.Width != 4 {
			res := checkSelfSegment(obj, f, fx, fn, img, target, syms, tables)
			dataBytes += res.dataBytes
			tableMasked += res.masked
			outcome, detail := res.outcome, res.detail
			if outcome == selfSkip {
				continue
			}
			for k := 0; k < 4; k++ {
				resolvedByte[int(fx.Offset)+k] = true
			}
			if outcome == selfBad {
				if fixupFault == "" {
					faultAt, fixupFault = int(fx.Offset), detail
				}
				continue
			}
			selfSegment++
			continue
		}
		at := int(fx.Offset)
		expected := fixupValue(fx, f.Bytes, fn.Address, addr)
		found := binary.LittleEndian.Uint32(target[at:])
		for k := 0; k < 4; k++ {
			resolvedByte[at+k] = true
		}
		if found != expected && fixupFault == "" {
			faultAt = at
			// Report addresses: for a relative fixup the stored value is a displacement, so convert it back.
			wantAddr, foundAddr := expected, found
			if fx.Relative {
				wantAddr += fn.Address + fx.Offset + 4
				foundAddr += fn.Address + fx.Offset + 4
			}
			fixupFault = fmt.Sprintf("fixup at 0x%08x to %q: expected address 0x%08x, the target calls address 0x%08x",
				fn.Address+fx.Offset, fx.Symbol, wantAddr, foundAddr)
		} else if found == expected {
			resolved++
			// The call went to the right address. When the object itself defines that function (an inline constructor or
			// destructor the compiler wrote), its own bytes are compared with the target's too: they hold, among other things,
			// the class name the compiler writes into a destructor, which an address check cannot see.
			if fixupFault == "" {
				if detail := verifyInline(obj, fx.Symbol, addr, img, syms, inline); detail != "" {
					faultAt, fixupFault = at, detail
				}
			}
		}
	}
	tableMasked += inline.masked
	masked := tableMasked
	for i, b := range f.Bytes {
		if resolvedByte[i] {
			continue
		}
		if f.Mask[i] {
			masked++
			continue
		}
		if b != target[i] {
			pos := i
			return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, FirstDiff: &pos,
				Reason: fmt.Sprintf("byte %d (address 0x%08x) differs", i, fn.Address+uint32(i))})
		}
	}
	if fixupFault != "" {
		return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, FirstDiff: &faultAt, Reason: fixupFault})
	}
	if masked > maxMasked {
		return miss(Verdict{Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked,
			Reason: fmt.Sprintf("%d masked bytes exceed the limit of %d", masked, maxMasked) + inline.unresolvedNote()})
	}
	reason := fmt.Sprintf("%d bytes at 0x%08x (resolved %d, masked %d)", fn.Size, fn.Address, resolved, masked)
	if selfSegment > 0 {
		reason += fmt.Sprintf("; resolved %d self-segment references", selfSegment)
	}
	if dataBytes > 0 {
		reason += fmt.Sprintf("; %d data-table bytes checked", dataBytes)
	}
	reason += inline.summary()
	if fn.Behind > 0 {
		reason += fmt.Sprintf("; %d bytes behind the function, the file's own unnamed code, equal the target", fn.Behind)
	}
	if fn.Gap > fn.Size {
		reason += fmt.Sprintf("; bytes %d..%d follow the function (not verified)", fn.Size, fn.Gap)
	}
	return Verdict{Same: true, Resolved: resolved, SelfSegment: selfSegment, DataBytes: dataBytes, Masked: masked, Reason: reason}, nil
}

// symbolResolver turns a fixup's target name into an address.
type symbolResolver struct {
	explicit  map[string]uint32
	fromNames bool
}

// nameTokenRe finds fn_ and g_ followed by letters and digits; resolve then checks that the token is a whole name part.
var nameTokenRe = regexp.MustCompile(`(?i)(?:fn|g)_([0-9a-z]*)`)

// resolve looks the name up in the explicit map first, then (when enabled) in the name itself. The name part must be
// fn_ or g_ followed by exactly eight hex digits and nothing else alphanumeric, and it must not continue a longer word on
// its left, so it matches inside compiler decoration such as "@fn_0043f799$qv" or "_g_00494af4" but not "xfn_0043f799".
// A name that spells two different addresses stays unresolved.
func (r symbolResolver) resolve(name string) (uint32, bool) {
	if a, ok := r.explicit[name]; ok {
		return a, true
	}
	if !r.fromNames {
		return 0, false
	}
	var found uint32
	var count int
	for _, m := range nameTokenRe.FindAllStringSubmatchIndex(name, -1) {
		if m[0] > 0 && isAlnum(name[m[0]-1]) {
			continue
		}
		digits := name[m[2]:m[3]]
		a, err := strconv.ParseUint(digits, 16, 32)
		if err != nil || len(digits) != 8 {
			return 0, false
		}
		if count > 0 && uint32(a) != found {
			return 0, false
		}
		found, count = uint32(a), count+1
	}
	return found, count > 0
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
