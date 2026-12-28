package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/omf"
	"reddington/internal/adapters/x86/pe"
)

// Function is one entry of a project's function list: where the source is, and what to match.
type Function struct {
	// Name is the entry's key, for example "ww_0043c8a4".
	Name string `toml:"name"`
	// Symbol is the function name to look for in the compiled object. It may be a declared name ("f") that is a
	// substring of the compiler's mangled symbol ("@f$qp1S"). When empty, Name is tried, and then the object's only
	// function if it defines exactly one.
	Symbol string `toml:"symbol"`
	// Source is a repository-relative path with no ".." segment.
	Source string `toml:"source"`
	// AddressText is the virtual address in the target, as "0x0043c8a4".
	AddressText string `toml:"address"`
	// Size is the function's size in bytes.
	Size int `toml:"size"`
	// Flags are the base compiler switches, separated by spaces.
	Flags string `toml:"flags"`
	// Gap is set instead of Size for an open function: the distance to the next function start, an upper bound on the size.
	// An open function declares its size in its source header (size=N) and the gate checks it against the gap.
	Gap int `toml:"gap"`
	// Lease says how a worker may take an open function. Empty: alone. LeaseWithParent: never alone, because the compiler
	// wrote it with the function named by Parent (an exception unwind funclet) and it is matched with that function.
	Lease string `toml:"lease"`
	// Parent names the function an entry with LeaseWithParent is matched with. It need not be an entry of the list.
	Parent string `toml:"parent"`
	// BasedExterns is the based_externs key that lists written for a patched gate carry. It is read so that such a list loads,
	// and nothing decides on it: which sources may declare a based extern, and the check of each one (see based.go), are the
	// same whether it is true, false or absent.
	BasedExterns bool `toml:"based_externs"`

	// Address is AddressText parsed; LoadFunctions fills it.
	Address uint32 `toml:"-"`
	// Ordinal is the 1-based position of this function's header among the function headers of its source file, and Total is
	// how many headers the file has; Check fills both. They let a class member in a whole-file module, which has no declared
	// symbol, be taken as the object's function at the same position. Both are 0 when the position is not known.
	Ordinal, Total int `toml:"-"`
	// Behind is the behind=N the function's own header line declares: bytes of the file's unnamed code (its static init and exit
	// functions) that the compiler's symbol holds after the function. The compared extent is Size + Behind, all of it checked
	// against the target. 0 when the header declares none; Check fills it.
	Behind int `toml:"-"`
}

type functionFile struct {
	Function []Function `toml:"function"`
}

// LeaseWithParent is the Lease of an open function that is matched with its parent function and is not leased alone.
const LeaseWithParent = "with-parent"

// MaxFunctionSize bounds a function's declared size.
const MaxFunctionSize = 1 << 20

// LoadFunctions reads a function list such as .reddington/functions.toml and validates every entry. When wantSHA256 is not
// empty, the file's SHA-256 must equal it.
func LoadFunctions(file, wantSHA256 string) ([]Function, error) {
	raw, err := ReadPinned(file, wantSHA256)
	if err != nil {
		return nil, fmt.Errorf("function list: %w", err)
	}
	return ParseFunctions(raw)
}

// ReadPinned reads a file and, when wantSHA256 is not empty, requires its SHA-256 (64 hex digits) to match. The bytes that
// were hashed are the bytes returned, so the file cannot change between the check and the use.
func ReadPinned(file, wantSHA256 string) ([]byte, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the verifier names the file to pin and read; the gate reads it by design
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	if err := VerifyPinned(file, raw, wantSHA256); err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifyPinned checks bytes that were read elsewhere (a file of a git commit, say) against a pin. When wantSHA256 is not
// empty, the SHA-256 of raw must equal it; name is only used in the message.
func VerifyPinned(name string, raw []byte, wantSHA256 string) error {
	if wantSHA256 == "" {
		return nil
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, wantSHA256) {
		return fmt.Errorf("%s does not match its pinned SHA-256 (pinned %s, file is %s)", name, strings.ToLower(wantSHA256), got)
	}
	return nil
}

// ParseFunctions parses and validates the text of a function list.
func ParseFunctions(raw []byte) ([]Function, error) {
	var ff functionFile
	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ff); err != nil {
		return nil, fmt.Errorf("parse function list: %w", err)
	}
	seen := map[string]bool{}
	for i := range ff.Function {
		fn := &ff.Function[i]
		if err := fn.validate(); err != nil {
			return nil, fmt.Errorf("function list entry %d (%q): %w", i+1, fn.Name, err)
		}
		if seen[fn.Name] {
			return nil, fmt.Errorf("function list names %q twice", fn.Name)
		}
		seen[fn.Name] = true
	}
	return ff.Function, nil
}

func (f *Function) validate() error {
	if f.Name == "" {
		return fmt.Errorf("name is empty")
	}
	// A name is also a file name under accepted/ and the working directory, so it may not hold a separator or a "..".
	if !ValidFunctionName(f.Name) {
		return fmt.Errorf("name %q is not made of letters, digits, '_', '-' and '.', and does not start with a '.'", f.Name)
	}
	if err := checkSourcePath(f.Source); err != nil {
		return err
	}
	switch {
	case f.Lease != "" && f.Lease != LeaseWithParent:
		return fmt.Errorf("lease %q is not %q", f.Lease, LeaseWithParent)
	case (f.Lease == LeaseWithParent) != (f.Parent != ""):
		return fmt.Errorf("an entry has a lease of %q and a parent together, or neither", LeaseWithParent)
	case f.Parent == f.Name:
		return fmt.Errorf("an entry cannot be its own parent")
	}
	if f.Segmented() {
		seg, off, err := ParseSegmentOffset(f.AddressText)
		if err != nil {
			return err
		}
		f.Address = seg<<16 | off
	} else {
		addr, err := strconv.ParseUint(f.AddressText, 0, 32)
		if err != nil {
			return fmt.Errorf("address %q is not a 32-bit number: %v", f.AddressText, err)
		}
		f.Address = uint32(addr)
	}
	switch {
	case f.Size != 0 && f.Gap != 0:
		return fmt.Errorf("an entry has a size or a gap, not both")
	case f.Size == 0 && f.Gap == 0:
		return fmt.Errorf("an entry needs a size (a matched function) or a gap (an open one)")
	case f.Size != 0 && (f.Size < 1 || f.Size > MaxFunctionSize):
		return fmt.Errorf("size %d is not between 1 and %d", f.Size, MaxFunctionSize)
	case f.Size == 0 && (f.Gap < 1 || f.Gap > MaxFunctionSize):
		return fmt.Errorf("gap %d is not between 1 and %d", f.Gap, MaxFunctionSize)
	}
	return nil
}

// Segmented reports whether the function's address is a 16-bit segment:offset ("1:96ac"). Address then holds the segment
// number in its high half and the offset in its low half.
func (f Function) Segmented() bool { return strings.Contains(f.AddressText, ":") }

// ParseSegmentOffset reads a 16-bit address written as segment:offset, both hexadecimal with an optional 0x, the segment
// numbered from 1 as a 16-bit program's segment table numbers them ("1:96ac", "0x1:0x96ac").
func ParseSegmentOffset(text string) (seg, off uint32, err error) {
	s, o, ok := strings.Cut(text, ":")
	sv, serr := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 16)
	ov, oerr := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(o), "0x"), 16, 16)
	if !ok || serr != nil || oerr != nil || sv == 0 {
		return 0, 0, fmt.Errorf("address %q is not a 16-bit segment:offset with a segment from 1", text)
	}
	return uint32(sv), uint32(ov), nil
}

// checkSourcePath requires a repository-relative path with no ".." segment.
func checkSourcePath(p string) error {
	if p == "" {
		return fmt.Errorf("source is empty")
	}
	slashed := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(slashed, "/") || (len(slashed) > 1 && slashed[1] == ':') {
		return fmt.Errorf("source %q must be repository-relative", p)
	}
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return fmt.Errorf("source %q has a .. segment", p)
		}
	}
	return nil
}

// FindFunction returns the entry called name.
func FindFunction(list []Function, name string) (Function, error) {
	for _, f := range list {
		if f.Name == name {
			return f, nil
		}
	}
	return Function{}, fmt.Errorf("function %q is not in the function list", name)
}

// LoadMapSym reads a 16-bit program's Microsoft MAPSYM (.SYM) file, pinned when wantSHA256 is set, into the symbol map a
// 16-bit check uses: each public name to its segment<<16 | offset. A name the file defines twice is left out.
func LoadMapSym(file, wantSHA256 string) (map[string]uint32, error) {
	raw, err := ReadPinned(file, wantSHA256)
	if err != nil {
		return nil, err
	}
	syms, err := mapsym.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	out := map[string]uint32{}
	for name, s := range mapsym.Index(syms) {
		out[name] = uint32(s.Segment)<<16 | uint32(s.Offset)
	}
	return out, nil
}

// LoadImportLibs reads Microsoft import libraries (such as the Windows SDK's LIBW.LIB) into the imports a 16-bit check
// resolves far calls through. A name two libraries define differently is refused rather than guessed.
func LoadImportLibs(files []string) (map[string]omf.Import, error) {
	out := map[string]omf.Import{}
	for _, file := range files {
		raw, err := ReadPinned(file, "")
		if err != nil {
			return nil, err
		}
		imps, err := omf.Imports(raw)
		if err != nil {
			return nil, fmt.Errorf("import library %s: %w", file, err)
		}
		for name, imp := range imps {
			if had, ok := out[name]; ok && had != imp {
				return nil, fmt.Errorf("import library %s: %s is %+v there, but %+v in an earlier library", file, name, imp, had)
			}
			out[name] = imp
		}
	}
	return out, nil
}

// symbolAddressRe is the only spelling of an address a symbol map accepts: no decimal, octal, binary, sign or separator.
// ValidFunctionName says whether name can be a function's name: it is also a file name under accepted/ and the working
// directory, so it holds no separator and does not start with a '.'.
func ValidFunctionName(name string) bool { return functionNameRe.MatchString(name) }

var functionNameRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)

var symbolAddressRe = regexp.MustCompile(`^0x[0-9a-fA-F]{1,8}$`)

// symbolEntry is one `[[symbol]]` table of a symbol map.
type symbolEntry struct {
	Name        string `toml:"name"`
	AddressText string `toml:"address"`
}

type symbolFile struct {
	Symbol []symbolEntry `toml:"symbol"`
}

// LoadSymbols reads a symbol map: public names and virtual addresses, never bytes. When wantSHA256 is not empty, the file's
// SHA-256 must equal it.
func LoadSymbols(file, wantSHA256 string) (map[string]uint32, error) {
	raw, err := ReadPinned(file, wantSHA256)
	if err != nil {
		return nil, fmt.Errorf("symbol map: %w", err)
	}
	return ParseSymbols(raw)
}

// ParseSymbols parses and validates the text of a symbol map.
func ParseSymbols(raw []byte) (map[string]uint32, error) {
	var sf symbolFile
	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sf); err != nil {
		return nil, fmt.Errorf("parse symbol map: %w", err)
	}
	out := make(map[string]uint32, len(sf.Symbol))
	for i, e := range sf.Symbol {
		if e.Name == "" {
			return nil, fmt.Errorf("symbol map entry %d has no name", i+1)
		}
		if !symbolAddressRe.MatchString(e.AddressText) {
			return nil, fmt.Errorf("symbol map entry %q: address %q is not 0x followed by one to eight hex digits", e.Name, e.AddressText)
		}
		addr, err := strconv.ParseUint(e.AddressText[2:], 16, 32)
		if err != nil || addr == 0 {
			return nil, fmt.Errorf("symbol map entry %q: address %q is not a non-zero 32-bit number", e.Name, e.AddressText)
		}
		if _, dup := out[e.Name]; dup {
			return nil, fmt.Errorf("symbol map names %q twice", e.Name)
		}
		out[e.Name] = uint32(addr)
	}
	return out, nil
}

// ValidateSymbolsInImage refuses a symbol map that places a name outside the target image, so a map cannot claim an address
// the executable does not have. It reads only the section table of the target.
func ValidateSymbolsInImage(target string, syms map[string]uint32) error {
	if len(syms) == 0 {
		return nil
	}
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the target is the executable the verifier was configured with
	if err != nil {
		return fmt.Errorf("symbol map: read the target: %w", err)
	}
	var contains func(uint32) bool
	img, err := pe.Parse(raw)
	if err == nil {
		contains = img.Contains
	} else {
		// A 16-bit program's map holds segment<<16 | offset, and its address must lie inside a segment's data.
		nimg, neErr := ne.Parse(raw)
		if neErr != nil {
			return fmt.Errorf("symbol map: %w", err)
		}
		contains = nimg.Contains
	}
	names := make([]string, 0, len(syms))
	for name := range syms {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !contains(syms[name]) {
			return fmt.Errorf("symbol map: %q is at 0x%08x, which is outside every section of the target", name, syms[name])
		}
	}
	return nil
}
