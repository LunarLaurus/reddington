package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Function is one entry of a project's function list: where the source is, and what to match.
type Function struct {
	// Name is the entry's key.
	Name string `toml:"name"`
	// Symbol is the function name to look for in the compiled object. When empty, Name is tried, and then the object's
	// only function if it defines exactly one.
	Symbol string `toml:"symbol"`
	// Source is a repository-relative path with no ".." segment.
	Source string `toml:"source"`
	// AddressText is the address the function runs at, as "0x8009811c".
	AddressText string `toml:"address"`
	// OffsetText is where the function's bytes are in a ROM target, as "0x000a70cc". Empty for an executable target.
	OffsetText string `toml:"offset"`
	// Size is the function's size in bytes.
	Size int `toml:"size"`
	// Flags are the compiler switches, separated by spaces.
	Flags string `toml:"flags"`
	// Gap is set instead of Size for an open function: the distance to the next function start, an upper bound on the
	// size. An open function declares its size in its source header (size=N) and the gate checks it against the gap.
	Gap int `toml:"gap"`

	// Address is AddressText parsed; LoadFunctions fills it.
	Address uint32 `toml:"-"`
	// Offset is OffsetText parsed, and HasOffset says there was one.
	Offset    uint32 `toml:"-"`
	HasOffset bool   `toml:"-"`
}

type functionFile struct {
	Function []Function `toml:"function"`
}

// MaxFunctionSize bounds a function's declared size.
const MaxFunctionSize = 1 << 20

// LoadFunctions reads a function list such as .reddington/functions.toml and validates every entry. When wantSHA256 is
// not empty, the file's SHA-256 must equal it.
func LoadFunctions(file, wantSHA256 string) ([]Function, error) {
	raw, err := ReadPinned(file, wantSHA256)
	if err != nil {
		return nil, fmt.Errorf("function list: %w", err)
	}
	return ParseFunctions(raw)
}

// ReadPinned reads a file and, when wantSHA256 is not empty, requires its SHA-256 (64 hex digits) to match. The bytes
// that were hashed are the bytes returned.
func ReadPinned(file, wantSHA256 string) ([]byte, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the verifier names the file to pin and read
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	if wantSHA256 != "" {
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, wantSHA256) {
			return nil, fmt.Errorf("%s does not match its pinned SHA-256 (pinned %s, file is %s)", file, strings.ToLower(wantSHA256), got)
		}
	}
	return raw, nil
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

var functionNameRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)

func (f *Function) validate() error {
	// A name is also a file name, so it may not hold a separator or start with a '.'.
	if !functionNameRe.MatchString(f.Name) {
		return fmt.Errorf("name %q is not made of letters, digits, '_', '-' and '.', and does not start with a '.'", f.Name)
	}
	if err := checkSourcePath(f.Source); err != nil {
		return err
	}
	var err error
	if f.Address, err = word(f.AddressText); err != nil || f.Address%4 != 0 {
		return fmt.Errorf("address %q is not a 4-byte aligned 32-bit number", f.AddressText)
	}
	if f.OffsetText != "" {
		if f.Offset, err = word(f.OffsetText); err != nil {
			return fmt.Errorf("offset %q is not a 32-bit number", f.OffsetText)
		}
		f.HasOffset = true
	}
	switch {
	case f.Size != 0 && f.Gap != 0:
		return fmt.Errorf("an entry has a size or a gap, not both")
	case f.Size == 0 && f.Gap == 0:
		return fmt.Errorf("an entry needs a size (a matched function) or a gap (an open one)")
	case f.Size != 0 && (f.Size < 4 || f.Size > MaxFunctionSize || f.Size%4 != 0):
		return fmt.Errorf("size %d is not a multiple of 4 from 4 to %d", f.Size, MaxFunctionSize)
	case f.Size == 0 && (f.Gap < 4 || f.Gap > MaxFunctionSize):
		return fmt.Errorf("gap %d is not between 4 and %d", f.Gap, MaxFunctionSize)
	}
	return nil
}

func word(text string) (uint32, error) {
	v, err := strconv.ParseUint(text, 0, 32)
	return uint32(v), err
}

// checkSourcePath requires a repository-relative path with no ".." segment.
func checkSourcePath(p string) error {
	if p == "" {
		return fmt.Errorf("source is empty")
	}
	slashed := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(slashed, "/") || strings.HasPrefix(slashed, "-") || (len(slashed) > 1 && slashed[1] == ':') {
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

var symbolAddressRe = regexp.MustCompile(`^0x[0-9a-fA-F]{1,8}$`)

type symbolFile struct {
	Symbol []struct {
		Name        string `toml:"name"`
		AddressText string `toml:"address"`
	} `toml:"symbol"`
}

// LoadSymbols reads a symbol map: public names and addresses, never bytes. "_gp" gives the global pointer that
// GP-relative references are resolved against. When wantSHA256 is not empty, the file's SHA-256 must equal it.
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

// addressNameRe is a name that says its own address, as splat writes them: func_80001000_2000, D_80002000.
var addressNameRe = regexp.MustCompile(`^(?:func|fn|D|g)_([0-9A-Fa-f]{8})(?:_[0-9A-Fa-f]+)?$`)
