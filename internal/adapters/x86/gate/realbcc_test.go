package gate

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

// The sources below are written for this test. They are compiled by the real Borland compiler when REDDINGTON_BCC_DIR names
// an unpacked copy; without it the test is skipped. The target image is built from the compiler's own object, the way a
// linker would lay it out, so the verdict is SAME, and then one byte of the table, the constant or the string is changed.
const realSources = `
extern int fn_00401000(int);
extern int fn_00401010(int);
extern int fn_00401100(const char*);
int swDense(int x)
{
    switch (x) {
    case 0: return fn_00401000(1);
    case 1: return fn_00401010(2);
    case 2: return 7;
    case 3: return fn_00401000(3);
    case 4: return 11;
    case 5: return fn_00401010(4);
    default: return -1;
    }
}
int useString(void)
{
    return fn_00401100("hello world");
}
double scale(double x) { return x * 3.14159 + 2.5; }
int toInt(double d) { return (int)(d + 0.5); }
`

// linkLike lays the function out at address like a linker would: named externals through the project rules, references to
// the function's own code at the address plus the distance, and every string literal copied after the function.
func linkLike(t *testing.T, cfg Config, f selected, address uint32) []byte {
	t.Helper()
	patched, _ := Patch(f.fn, address, cfg) // the named externals; the self references are written below
	image := bytes.Clone(patched)
	var tail []byte
	for _, fx := range f.fn.Fixups {
		if fx.Symbol != "" || fx.TargetSegment == 0 {
			continue
		}
		seg := f.obj.Segments[fx.TargetSegment-1]
		stored := binary.LittleEndian.Uint32(f.fn.Bytes[fx.Offset:])
		switch {
		case seg.Code:
			binary.LittleEndian.PutUint32(image[fx.Offset:], address+stored-f.fn.Offset)
		default:
			text, ok := literalAt(seg, stored)
			if !ok {
				t.Fatalf("fixup at %d is not a string literal", fx.Offset)
			}
			at := address + uint32(len(f.fn.Bytes)) + 0x20 + uint32(len(tail))
			binary.LittleEndian.PutUint32(image[fx.Offset:], at)
			tail = append(tail, text...)
		}
	}
	blob := append(bytes.Clone(image), make([]byte, 0x20)...)
	blob = append(blob, tail...)
	return blob
}

func TestRealBorlandObjectsAreCheckedAgainstALinkedLookalike(t *testing.T) {
	dir := os.Getenv("REDDINGTON_BCC_DIR")
	if dir == "" {
		t.Skip("REDDINGTON_BCC_DIR is not set: no real Borland compiler to run")
	}
	cases := []struct {
		symbol string
		flip   func(f selected) int // an offset inside the function image to change, or -1 for a string byte
		gap    int
	}{
		{"@swDense$qi", func(f selected) int { return 14 }, 0}, // the first table entry
		{"@useString$qv", func(selected) int { return -1 }, 0},
		{"@toInt$qd", func(f selected) int { return len(f.fn.Bytes) - 3 }, 200},
		{"@scale$qd", func(f selected) int { return len(f.fn.Bytes) - 3 }, 200}, // inside the double constant, after the ret
	}
	for _, c := range cases {
		t.Run(c.symbol, func(t *testing.T) {
			wd := t.TempDir()
			t.Chdir(wd)
			if err := os.WriteFile("f.cpp", []byte(realSources), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{
				Target: "target.exe", CompilerDir: filepath.ToSlash(dir), SymbolsFromNames: true,
				Symbols:  map[string]uint32{"__ftol": 0x4050f0},
				Function: Function{Name: "f", Source: "f.cpp", Symbol: c.symbol, Address: 0x401000, Size: 1, Flags: "-3 -O1"},
			}
			obj, err := Compile(context.Background(), cfg, ExecRunner{})
			if err != nil {
				t.Fatal(err)
			}
			fn, err := Select(obj, cfg.Function)
			if err != nil {
				t.Fatal(err)
			}
			sel := selected{obj: obj, fn: fn}
			cfg.Function.Size = len(fn.Bytes)
			if c.gap > 0 {
				cfg.Function.Gap = len(fn.Bytes) + c.gap
			}
			blob := linkLike(t, cfg, sel, 0x401000)
			write := func(b []byte) {
				if err := os.WriteFile("target.exe", x86fixture.PE(0x400000, b), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(blob)
			v, err := Check(context.Background(), cfg, ExecRunner{})
			if err != nil || !v.Same || v.Masked != 0 || v.SelfSegment == 0 {
				t.Fatalf("a faithful link: %+v, %v", v, err)
			}
			t.Logf("SAME: %s", v.Reason)

			bad := bytes.Clone(blob)
			at := c.flip(sel)
			if at < 0 {
				at = len(fn.Bytes) + 0x20 // the first byte of the string
			}
			bad[at] ^= 1
			write(bad)
			v, err = Check(context.Background(), cfg, ExecRunner{})
			if err != nil || v.Same {
				t.Fatalf("one changed byte at %d: %+v, %v", at, v, err)
			}
			t.Logf("DIFFERENT: %s", strings.TrimSpace(v.Reason))
		})
	}
}

// selected is an object with the function chosen from it.
type selected struct {
	obj *object.Object
	fn  object.Function
}
