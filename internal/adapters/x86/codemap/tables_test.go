package codemap

import (
	"bytes"
	"encoding/binary"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// tabled is a program whose first function runs a start-up table, and whose data holds that table and an exception table:
//
//	0x00 push last; push first; call 0x40; ret
//	0x20 a catch block that only the exception table names
//	0x30 a static initialiser that only the start-up table names: jmp 0x35
//	0x35 the body it jumps to: ret
//	0x40 the function that walks the table: ret
func tabled(t *testing.T) []byte {
	t.Helper()
	const data = 0x420000
	d := make([]byte, 0x60)
	put := func(at int, v uint32) { binary.LittleEndian.PutUint32(d[at:], v) }
	put(0x04, base+0x30)     // the table's one entry, between two empty slots
	put(0x10, funcInfoFirst) // the exception table
	put(0x14, 1)             // states
	put(0x1C, 1)             // try blocks
	put(0x20, data+0x30)     // the try block map
	put(0x38, 1)             // the try block's end of catches
	put(0x3C, 1)             // one catch
	put(0x40, data+0x50)     // its handlers
	put(0x5C, base+0x20)     // the handler's address
	return x86fixture.PEProgramData(0x400000, 0x50, 0, "KERNEL32.dll", []string{"ExitProcess"}, func([]uint32) []byte {
		c := bytes.Repeat([]byte{0xCC}, 0x50)
		copy(c[0x00:], []byte{0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3})
		binary.LittleEndian.PutUint32(c[0x01:], data+8)
		binary.LittleEndian.PutUint32(c[0x06:], data)
		rel(c, 0x0A, 0x40)
		copy(c[0x20:], []byte{0xB8, 0, 0x10, 0x40, 0, 0xC3})
		c[0x30] = 0xE9
		rel(c, 0x30, 0x35)
		c[0x35], c[0x40] = 0xC3, 0xC3
		return c
	}, d)
}

func TestCatchBlocksAndStaticInitialisersAreCounted(t *testing.T) {
	m := build(t, parse(t, tabled(t)), msvc(base))
	got := map[uint32]Function{}
	for _, f := range m.Functions {
		got[f.Start] = f
	}
	for _, want := range []struct {
		at, end               uint32
		kind, foundBy, detail string
	}{
		{base + 0x20, base + 0x26, KindCatch, "catch", "the catch block of a try in the function before it"},
		{base + 0x30, base + 0x35, KindProgram, "initialiser", "static initialiser"},
		{base + 0x35, base + 0x36, KindProgram, "initialiser", "static initialiser"},
	} {
		f, ok := got[want.at]
		if !ok || f.End != want.end || f.Kind != want.kind || f.FoundBy != want.foundBy || f.Detail != want.detail {
			t.Errorf("at %#x: got %+v, want %+v", want.at, f, want)
		}
	}
}

func TestOnlyMicrosoftsTablesAreRead(t *testing.T) {
	for _, f := range build(t, parse(t, tabled(t)), borland(base)).Functions {
		if f.FoundBy == "catch" || f.FoundBy == "initialiser" || f.Kind == KindCatch {
			t.Errorf("read a table in a Borland program: %+v", f)
		}
	}
}
