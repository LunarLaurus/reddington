package codemap

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

const base = 0x401000 // the code section of every synthetic program

// rel writes the rel32 of a call or jmp at offset at (the opcode byte) to the target offset.
func rel(code []byte, at, target int) {
	binary.LittleEndian.PutUint32(code[at+1:], uint32(int32(target-(at+5)))) //nolint:gosec // G115: small test offsets
}

func msvc(ghidra ...uint32) Options { return Options{Family: Families["msvc"], Ghidra: ghidra} }

func borland(ghidra ...uint32) Options { return Options{Family: Families["borland"], Ghidra: ghidra} }

// sample is a program with one example of every shape the map must handle, at these offsets in the code section:
//
//	0x000 f1: push ebp; mov ebp, esp; call 0x010; call 0x0b0; pop ebp; ret            then int 3 fill
//	0x010 f2: a switch on [esp+4] through a three-entry jump table that follows its code  then nop fill
//	0x060 an import thunk: jmp [ExitProcess]
//	0x070 only a jump: jmp 0x000
//	0x080 a this-adjusting thunk: sub ecx, 4; jmp 0x000
//	0x090 a function no list has and nothing calls: mov eax, [esp+4]; ret
//	0x0a0 data: in al, 0x12; in eax, 0x34; cli; sti
//	0x0b0 a function Ghidra missed, called by f1: xor eax, eax; jmp [GetVersion] (a tail jump through the import table)
func sample(t *testing.T) *pe.Image {
	t.Helper()
	data := x86fixture.PEProgram(0x400000, 0xC0, 0, "KERNEL32.dll", []string{"ExitProcess", "GetVersion"},
		func(slots []uint32) []byte {
			c := bytes.Repeat([]byte{0xCC}, 0xC0)
			copy(c[0x00:], []byte{0x55, 0x8B, 0xEC, 0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x5D, 0xC3})
			rel(c, 0x03, 0x10)
			rel(c, 0x08, 0xB0)
			f2 := []byte{
				0x8B, 0x44, 0x24, 0x04, // mov eax, [esp+4]
				0x83, 0xF8, 0x02, // cmp eax, 2
				0x77, 0x12, // ja default (0x10+0x09+0x12 = 0x2b)
				0xFF, 0x24, 0x85, 0, 0, 0, 0, // jmp [eax*4 + table]
				0x33, 0xC0, 0xC3, // 0x020 case 0: xor eax, eax; ret
				0xB8, 1, 0, 0, 0, 0xC3, // 0x023 case 1: mov eax, 1; ret
				0x90, 0x90, // 0x029 inside the function: never reached, so not part of it
				0xB8, 2, 0, 0, 0, 0xC3, // 0x02b case 2 and default: mov eax, 2; ret
				0x90, 0x90, 0x90, // 0x031 fill up to the table
			}
			copy(c[0x10:], f2)
			binary.LittleEndian.PutUint32(c[0x10+12:], base+0x34)
			for i, target := range []uint32{0x20, 0x23, 0x2B} {
				binary.LittleEndian.PutUint32(c[0x34+4*i:], base+target)
			}
			for i := 0x40; i < 0x60; i++ {
				c[i] = 0x90
			}
			c[0x60], c[0x61] = 0xFF, 0x25
			binary.LittleEndian.PutUint32(c[0x62:], slots[0])
			c[0x70] = 0xE9
			rel(c, 0x70, 0x00)
			copy(c[0x80:], []byte{0x83, 0xE9, 0x04, 0xE9})
			rel(c, 0x83, 0x00)
			copy(c[0x90:], []byte{0x8B, 0x44, 0x24, 0x04, 0xC3})
			copy(c[0xA0:], []byte{0xE4, 0x12, 0xE5, 0x34, 0xFA, 0xFB})
			copy(c[0xB0:], []byte{0x33, 0xC0, 0xFF, 0x25})
			binary.LittleEndian.PutUint32(c[0xB4:], slots[1])
			return c
		})
	return parse(t, data)
}

func parse(t *testing.T, data []byte) *pe.Image {
	t.Helper()
	img, err := pe.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func build(t *testing.T, img *pe.Image, opt Options) *Map {
	t.Helper()
	m, err := Build(img, opt)
	if err != nil {
		t.Fatal(err)
	}
	if total := m.Code.InFunctions + m.Code.InCandidates + m.Code.Fill + m.Code.Other; total != m.CodeEnd-m.CodeStart {
		t.Fatalf("the code section does not add up: %+v is %d of %d bytes", m.Code, total, m.CodeEnd-m.CodeStart)
	}
	return m
}

func find(t *testing.T, list []Function, start uint32) Function {
	t.Helper()
	for _, f := range list {
		if f.Start == start {
			return f
		}
	}
	t.Fatalf("no function at %#x", start)
	return Function{}
}

func starts(list []Function) []uint32 {
	out := make([]uint32, len(list))
	for i, f := range list {
		out[i] = f.Start
	}
	return out
}

func TestEveryShapeIsMappedAndCountedOnce(t *testing.T) {
	m := build(t, sample(t), msvc(base, base+0x10, base+0x60, base+0x70, base+0x80))
	if got := starts(m.Functions); len(got) != 6 {
		t.Fatalf("trusted starts %#x; want the five listed and the call target 0x4010b0", got)
	}
	if got := starts(m.Candidates); len(got) != 1 || got[0] != base+0x90 {
		t.Fatalf("candidates %#x; want only the gap function at 0x401090", got)
	}
	cases := []struct {
		start                    uint32
		size                     uint32
		kind, foundBy, detailHas string
	}{
		{base, 15, "program", "ghidra", ""},
		{base + 0x10, 0x30, "program", "ghidra", ""}, // through the jump table at 0x34..0x3f
		{base + 0x60, 6, "import thunk", "ghidra", "jumps through the import table"},
		{base + 0x70, 5, "program", "ghidra", "only a jump to 0x00401000"},
		{base + 0x80, 8, "program", "ghidra", "made by the compiler: adjusts this by -4"},
		{base + 0xB0, 8, "program", "call", ""},
	}
	for _, c := range cases {
		f := find(t, m.Functions, c.start)
		if f.Size() != c.size || f.Kind != c.kind || f.FoundBy != c.foundBy || !strings.Contains(f.Detail, c.detailHas) {
			t.Errorf("%#x: size %d kind %q found by %q detail %q; want %d %q %q %q", c.start, f.Size(), f.Kind,
				f.FoundBy, f.Detail, c.size, c.kind, c.foundBy, c.detailHas)
		}
	}
	if f := find(t, m.Candidates, base+0x90); f.Size() != 5 || f.FoundBy != "gap" {
		t.Errorf("the gap candidate: %+v", f)
	}
	if f := find(t, m.Functions, base+0x60); f.Name != "ExitProcess" || f.NameFrom != "import" {
		t.Errorf("the import thunk is named %q from %q", f.Name, f.NameFrom)
	}
	if f := find(t, m.Functions, base); len(f.Calls) != 2 || f.Calls[0] != base+0x10 || f.Calls[1] != base+0xB0 {
		t.Errorf("f1 calls %#x", f.Calls)
	}
	f := find(t, m.Functions, base+0xB0)
	if len(f.Imports) != 1 || f.Imports[0] != "KERNEL32.dll!GetVersion" || f.CalledBy != 1 {
		t.Errorf("the tail jump: imports %v, called by %d", f.Imports, f.CalledBy)
	}
	if m.Code.Other < 6 {
		t.Errorf("the data at 0x0a0 is not counted as other bytes: %+v", m.Code)
	}
}

// A candidate never shortens a trusted function: a data value that points into the middle of a listed function's code is
// a label or a coincidence, not a start.
func TestACandidateNeverCutsATrustedFunction(t *testing.T) {
	table := make([]byte, 4)
	binary.LittleEndian.PutUint32(table, base+3) // into the middle of mov eax, [ebp+0x10]
	data := x86fixture.PEProgramData(0x400000, 0x10, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := bytes.Repeat([]byte{0xCC}, 0x10)
		copy(c, []byte{0x55, 0x8B, 0x45, 0x10, 0x5D, 0xC3}) // push ebp; mov eax, [ebp+0x10]; pop ebp; ret
		return c
	}, table)
	m := build(t, parse(t, data), msvc(base))
	if f := find(t, m.Functions, base); f.Size() != 6 {
		t.Errorf("the listed function is %d bytes; want 6", f.Size())
	}
	if len(m.Candidates) != 0 {
		t.Errorf("candidates %#x; want none", starts(m.Candidates))
	}
}

// A pointer that lands mid-instruction in a gap is not a start either: the byte before it is no boundary.
func TestAPointerStartMustFollowABoundary(t *testing.T) {
	table := make([]byte, 8)
	binary.LittleEndian.PutUint32(table, base+0x12)     // mid-instruction in unlisted code
	binary.LittleEndian.PutUint32(table[4:], base+0x10) // its true start, after int 3 fill
	data := x86fixture.PEProgramData(0x400000, 0x20, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := bytes.Repeat([]byte{0xCC}, 0x20)
		c[0] = 0xC3
		copy(c[0x10:], []byte{0x8B, 0x45, 0x10, 0x8B, 0x44, 0x24, 0x04, 0xC3})
		return c
	}, table)
	m := build(t, parse(t, data), msvc(base))
	if got := starts(m.Candidates); len(got) != 1 || got[0] != base+0x10 {
		t.Errorf("candidates %#x; want only 0x401010", got)
	}
}

// Constants the code reads from just after it belong to the function: Borland's compiler puts them there.
func TestConstantsAfterTheCodeBelongToTheFunction(t *testing.T) {
	data := x86fixture.PEProgram(0x400000, 0x18, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := make([]byte, 0x18)
		copy(c, []byte{0xDD, 0x05, 0x08, 0x10, 0x40, 0x00, 0xC3})   // fld qword ptr [0x401008]; ret
		binary.LittleEndian.PutUint64(c[0x08:], 0x400921FB54442D18) // the constant, after one byte of pad
		c[0x10] = 0xC3                                              // the next function
		return c
	})
	m := build(t, parse(t, data), borland(base, base+0x10))
	if f := find(t, m.Functions, base); f.Size() != 0x10 {
		t.Errorf("the function with its constant is %d bytes; want 16", f.Size())
	}
}

// Borland pads functions with zero bytes; the pad is not part of the function but fill between functions.
func TestABorlandZeroPadIsFillAndAGapAfterItIsSearched(t *testing.T) {
	data := x86fixture.PEProgram(0x400000, 0x10, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := make([]byte, 0x10)
		c[0] = 0xC3                                          // a listed function
		copy(c[0x04:], []byte{0x8B, 0x44, 0x24, 0x04, 0xC3}) // after three zeros, a function nothing names
		return c
	})
	m := build(t, parse(t, data), borland(base))
	if f := find(t, m.Functions, base); f.Size() != 1 {
		t.Errorf("the listed function is %d bytes; want 1, its pad excluded", f.Size())
	}
	if f := find(t, m.Candidates, base+4); f.FoundBy != "gap" || f.Size() != 5 {
		t.Errorf("got %+v", f)
	}
}

// Borland's compiler can leave code no path reaches at the end of a function (xor eax, eax; pop ebp; ret after the real
// return). With no fill between, it is the function's own tail, not a function of its own; a Microsoft program keeps it
// apart, as a candidate.
func TestABorlandDeadTailBelongsToItsFunction(t *testing.T) {
	data := x86fixture.PEProgram(0x400000, 0x10, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := make([]byte, 0x10)
		copy(c, []byte{0x55, 0x33, 0xC0, 0x40, 0x5D, 0xC3, 0x33, 0xC0, 0x5D, 0xC3}) // ...; ret, then the dead tail
		c[0x0C] = 0xC3                                                              // the next listed function
		return c
	})
	img := parse(t, data)
	if f := find(t, build(t, img, borland(base, base+0x0C)).Functions, base); f.Size() != 10 {
		t.Errorf("Borland: the function with its dead tail is %d bytes; want 10", f.Size())
	}
	m := build(t, img, msvc(base, base+0x0C))
	if f := find(t, m.Functions, base); f.Size() != 6 {
		t.Errorf("Microsoft: the function is %d bytes; want 6", f.Size())
	}
	if f := find(t, m.Candidates, base+6); f.FoundBy != "gap" {
		t.Errorf("Microsoft: the tail is not a gap candidate: %+v", f)
	}
}

// A whole function that follows another directly sets up its own frame; it is not a tail.
func TestABorlandFunctionRightAfterAnotherIsNotATail(t *testing.T) {
	data := x86fixture.PEProgram(0x400000, 0x10, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
		c := make([]byte, 0x10)
		copy(c, []byte{0xC3, 0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x5D, 0xC3}) // ret; then push ebp; mov ebp, esp; ...; ret
		c[0x0C] = 0xC3
		return c
	})
	m := build(t, parse(t, data), borland(base, base+0x0C))
	if f := find(t, m.Functions, base); f.Size() != 1 {
		t.Errorf("the first function took the next one: %d bytes", f.Size())
	}
	if f := find(t, m.Candidates, base+1); f.Size() != 7 {
		t.Errorf("the second function: %+v", f)
	}
}

// An import thunk is unambiguous by its shape: a 6-byte jump through the program's own import table. Found by a pointer
// or in a gap, it is still a trusted function, so every import thunk is counted where it belongs.
func TestAnImportThunkOnlyAPointerFindsIsTrusted(t *testing.T) {
	data := x86fixture.PEProgram(0x400000, 0x10, 0, "A.dll", []string{"handler"}, func(slots []uint32) []byte {
		c := bytes.Repeat([]byte{0xCC}, 0x10)
		copy(c, []byte{0x68, 0x08, 0x10, 0x40, 0x00, 0xC3}) // push offset 0x401008; ret
		c[8], c[9] = 0xFF, 0x25
		binary.LittleEndian.PutUint32(c[10:], slots[0])
		return c
	})
	m := build(t, parse(t, data), msvc(base))
	f := find(t, m.Functions, base+8)
	if f.Kind != KindImportThunk || f.FoundBy != "pointer" || f.Name != "handler" {
		t.Errorf("got %+v", f)
	}
	if len(m.Candidates) != 0 {
		t.Errorf("candidates %#x", starts(m.Candidates))
	}
}

func TestEveryRunnableCompilerFamilyHasRules(t *testing.T) {
	for _, p := range family.Profiles {
		if !p.Runnable || !p.PE() { // the code map reads PE programs; a 16-bit family has none to map
			continue
		}
		f, ok := Families[p.Family]
		if !ok || len(f.Fill) == 0 {
			t.Errorf("profile %s: family %q has no code map rules", p.ID, p.Family)
		}
	}
	if _, err := Build(sample(t), Options{Ghidra: []uint32{base}}); err == nil {
		t.Error("a map with no family rules was built")
	}
}

func TestAKnownLibraryFunctionIsMarkedRTL(t *testing.T) {
	opt := msvc(base, base+0x10)
	opt.RTL = map[uint32]string{base + 0x10: "_switch"}
	m := build(t, sample(t), opt)
	if f := find(t, m.Functions, base+0x10); f.Kind != "rtl" || f.Name != "_switch" || f.NameFrom != "library symbol" {
		t.Errorf("got %+v", f)
	}
}

func TestStartsOutsideTheCodeAreReportedNotMapped(t *testing.T) {
	m := build(t, sample(t), msvc(base, 0x10000))
	if len(m.Ignored) != 1 || m.Ignored[0] != 0x10000 {
		t.Errorf("ignored %#x", m.Ignored)
	}
}

func TestTheTablesAreStable(t *testing.T) {
	m := build(t, sample(t), msvc(base, base+0x10))
	a, b := m.CSV("x"), m.CSV("x")
	if !bytes.Equal(a, b) {
		t.Fatal("two renderings differ")
	}
	lines := strings.Split(string(a), "\n")
	if lines[0] != "# x" || lines[1] != strings.Join(Columns, ",") {
		t.Fatalf("header %q %q", lines[0], lines[1])
	}
	if !strings.HasPrefix(lines[2], "0x00401000,0x0040100f,15,program,fn_00401000,address,,0,0x00401010 0x004010b0,,yes,ghidra") {
		t.Errorf("first row %q", lines[2])
	}
	if c := string(m.CandidatesCSV("y")); !strings.Contains(c, ",gap") {
		t.Errorf("the candidates table: %q", c)
	}
}

func TestAStartListIsReadWithCommentsAndASixteenBitListIsRefused(t *testing.T) {
	got, err := ParseStarts(strings.NewReader("# a header\n0x00401010\n\n0x00401000\n0x00401000\n"))
	if err != nil || len(got) != 2 || got[0] != 0x401000 {
		t.Fatalf("got %#x, %v", got, err)
	}
	if _, err := ParseStarts(strings.NewReader("0x1000:0034\n")); err == nil || !strings.Contains(err.Error(), "16-bit") {
		t.Errorf("a segment:offset list: %v", err)
	}
	if _, err := ParseStarts(strings.NewReader("zz\n")); err == nil {
		t.Error("a line that is not an address was accepted")
	}
	rtl, err := ParseRTL(strings.NewReader("# names\naddress,name\n0x00401000,_memset\n"))
	if err != nil || rtl[0x401000] != "_memset" {
		t.Errorf("rtl %v, %v", rtl, err)
	}
}

// Random code with random starts never panics, never hangs, always adds up, and nothing overlaps.
func TestRandomCodeIsMappedSafely(t *testing.T) {
	r := rand.New(rand.NewSource(1)) //nolint:gosec // G404: a fixed seed makes the test repeatable
	for round := 0; round < 40; round++ {
		size := 0x200
		data := x86fixture.PEProgram(0x400000, size, 0, "A.dll", []string{"f"}, func(slots []uint32) []byte {
			c := make([]byte, size)
			r.Read(c)
			return c
		})
		var list []uint32
		for i := 0; i < 8; i++ {
			list = append(list, base+uint32(r.Intn(size+0x40))) //nolint:gosec // G115: small test sizes
		}
		opt := msvc(list...)
		if round%2 == 1 {
			opt = borland(list...)
		}
		m := build(t, parse(t, data), opt)
		all := append(append([]Function(nil), m.Functions...), m.Candidates...)
		for i := range all {
			for j := range all {
				if i != j && all[i].Start < all[j].End && all[j].Start < all[i].End {
					t.Fatalf("round %d: %#x and %#x overlap", round, all[i].Start, all[j].Start)
				}
			}
		}
	}
}
