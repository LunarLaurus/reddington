package libmatch

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// A signature store holds what the matchers need to know about one library, and none of its bytes: for each function (and
// for a 16-bit library each module code segment) its name, its length, the positions its relocations fill, a hash of the
// other bytes and the names it calls. It is gzip-compressed JSON.

// storeFormat names the layout of a store file. A change that an older reader would misread takes a new number.
const storeFormat = "reddington-signatures/1"

const (
	// maxStore caps the size of a store once uncompressed.
	maxStore = 256 << 20
	// maxSignature caps the length of one function or segment in a store.
	maxSignature = 8 << 20
)

// Sum is the hash a signature keeps of the bytes no relocation fills: the first 16 bytes of the SHA-256 of the function
// with those positions set to zero.
type Sum [16]byte

// Library is one library as the matchers see it.
type Library struct {
	// Name is the library's file name.
	Name string
	// SHA256 is the hash of the library file, which tells releases of a toolset apart.
	SHA256 string
	// Functions are the functions of a 32-bit library.
	Functions []Candidate
	// Skipped counts the members that did not read as objects, by reason.
	Skipped map[string]int
	// Modules is the number of modules of an OMF library, and Segments their code segments: what a 16-bit program is
	// matched against.
	Modules  int
	Segments []Shape
	// Bits is the width of the library's code, 16 or 32; 0 when it is not known, as for a store written without it.
	Bits int
}

type storeFile struct {
	Format    string          `json:"format"`
	Library   string          `json:"library"`
	SHA256    string          `json:"sha256"`
	Skipped   map[string]int  `json:"skipped,omitempty"`
	Modules   int             `json:"modules,omitempty"`
	Bits      int             `json:"bits,omitempty"`
	Functions []storeFunction `json:"functions,omitempty"`
	Segments  []storeSegment  `json:"segments,omitempty"`
}

type storeFunction struct {
	Name   string      `json:"n"`
	Member string      `json:"m"`
	Length int         `json:"l"`
	Reloc  []int       `json:"r,omitempty"` // start, length pairs
	Sum    string      `json:"h"`
	Whole  bool        `json:"w,omitempty"`
	Calls  []storeCall `json:"c,omitempty"`
}

type storeCall struct {
	Offset int    `json:"o"`
	Callee string `json:"n"`
}

type storeSegment struct {
	Module     string `json:"m"`
	Name       string `json:"n,omitempty"`
	Length     int    `json:"l,omitempty"`
	Reloc      []int  `json:"r,omitempty"`
	Sum        string `json:"h,omitempty"`
	NearCalls  []int  `json:"f,omitempty"`
	Unreadable string `json:"u,omitempty"`
}

// sumOf hashes the first len(mask) bytes of view as a signature does. Where near holds an offset and view has the nop
// there that the linker writes when it makes a far call near, the far call's opcode is hashed instead.
func sumOf(view []byte, mask []bool, near []int) Sum {
	return sumInto(make([]byte, len(mask)), view, mask, near)
}

// sumInto is sumOf with the caller's buffer, which is as long as the mask.
func sumInto(buf, view []byte, mask []bool, near []int) Sum {
	clear(buf[copy(buf, view):])
	for _, at := range near {
		if buf[at] == opNop {
			buf[at] = opCallFar
		}
	}
	for i, m := range mask {
		if m {
			buf[i] = 0
		}
	}
	full := sha256.Sum256(buf)
	var s Sum
	copy(s[:], full[:])
	return s
}

// ranges writes the positions a mask covers as start, length pairs.
func ranges(mask []bool, length int) []int {
	var out []int
	for i := 0; i < length && i < len(mask); i++ {
		if !mask[i] {
			continue
		}
		if n := len(out); n > 0 && out[n-2]+out[n-1] == i {
			out[n-1]++
			continue
		}
		out = append(out, i, 1)
	}
	return out
}

func maskOf(pairs []int, length int) ([]bool, error) {
	if length < 0 || length > maxSignature || len(pairs)%2 != 0 {
		return nil, errors.New("a signature's length or relocation list is not valid")
	}
	mask := make([]bool, length)
	for i := 0; i < len(pairs); i += 2 {
		at, n := pairs[i], pairs[i+1]
		if at < 0 || n < 0 || at > length || n > length-at {
			return nil, errors.New("a relocation lies outside its function")
		}
		for j := at; j < at+n; j++ {
			mask[j] = true
		}
	}
	return mask, nil
}

func parseSum(text string) (Sum, error) {
	var s Sum
	b, err := hex.DecodeString(text)
	if err != nil || len(b) != len(s) {
		return s, fmt.Errorf("a signature's hash is not %d hex digits", 2*len(s))
	}
	copy(s[:], b)
	return s, nil
}

// IsStore reports whether data is a signature store. No library starts with the gzip magic.
func IsStore(data []byte) bool { return len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b }

// EncodeStore writes a library as a signature store. The same library gives the same bytes.
func EncodeStore(lib Library) ([]byte, error) {
	f := storeFile{Format: storeFormat, Library: lib.Name, SHA256: lib.SHA256, Skipped: lib.Skipped, Modules: lib.Modules, Bits: lib.Bits}
	for _, c := range lib.Functions {
		sum := c.Sum
		mask := c.Mask
		if c.Code != nil {
			sum = sumOf(c.Code, c.Mask[:len(c.Code)], nil)
		}
		out := storeFunction{Name: c.Name, Member: c.Member, Length: c.Size(), Reloc: ranges(mask, c.Size()),
			Sum: hex.EncodeToString(sum[:]), Whole: c.Whole}
		for _, call := range c.Calls {
			out.Calls = append(out.Calls, storeCall(call))
		}
		f.Functions = append(f.Functions, out)
	}
	for _, s := range lib.Segments {
		out := storeSegment{Module: s.Module, Name: s.Name, Length: s.Size(), NearCalls: s.NearCalls, Unreadable: s.Unreadable}
		if s.Unreadable == "" {
			sum := s.Sum
			if s.Code != nil {
				mask := make([]bool, len(s.Code))
				copy(mask, s.Mask)
				sum = sumOf(s.Code, mask, s.NearCalls)
			}
			out.Reloc = ranges(s.Mask, s.Size())
			out.Sum = hex.EncodeToString(sum[:])
		}
		f.Segments = append(f.Segments, out)
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(zw).Encode(f); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeStore reads a signature store.
func DecodeStore(data []byte) (Library, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Library{}, fmt.Errorf("signature store: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxStore+1))
	if err != nil {
		return Library{}, fmt.Errorf("signature store: %w", err)
	}
	if len(raw) > maxStore {
		return Library{}, errors.New("signature store: larger than the reader accepts")
	}
	var f storeFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return Library{}, fmt.Errorf("signature store: %w", err)
	}
	if f.Format != storeFormat {
		return Library{}, fmt.Errorf("signature store: format %q, this version reads %q", f.Format, storeFormat)
	}
	lib := Library{Name: f.Library, SHA256: f.SHA256, Skipped: f.Skipped, Modules: f.Modules, Bits: f.Bits}
	for _, s := range f.Functions {
		mask, err := maskOf(s.Reloc, s.Length)
		if err != nil {
			return Library{}, fmt.Errorf("signature store: %s: %w", s.Name, err)
		}
		sum, err := parseSum(s.Sum)
		if err != nil {
			return Library{}, fmt.Errorf("signature store: %s: %w", s.Name, err)
		}
		c := Candidate{Name: s.Name, Member: s.Member, Mask: mask, Length: s.Length, Sum: sum, Whole: s.Whole}
		for _, call := range s.Calls {
			if call.Offset < 0 || call.Offset > s.Length-4 {
				return Library{}, fmt.Errorf("signature store: %s: a call lies outside the function", s.Name)
			}
			c.Calls = append(c.Calls, Call(call))
		}
		lib.Functions = append(lib.Functions, c)
	}
	for _, s := range f.Segments {
		out := Shape{Module: s.Module, Name: s.Name, Unreadable: s.Unreadable}
		if s.Unreadable == "" {
			mask, err := maskOf(s.Reloc, s.Length)
			if err != nil {
				return Library{}, fmt.Errorf("signature store: %s: %w", s.Module, err)
			}
			sum, err := parseSum(s.Sum)
			if err != nil {
				return Library{}, fmt.Errorf("signature store: %s: %w", s.Module, err)
			}
			for _, at := range s.NearCalls {
				if at < 0 || at >= s.Length {
					return Library{}, fmt.Errorf("signature store: %s: a call lies outside the segment", s.Module)
				}
			}
			out.Length, out.Mask, out.Sum, out.NearCalls = s.Length, mask, sum, s.NearCalls
		}
		lib.Segments = append(lib.Segments, out)
	}
	return lib, nil
}
