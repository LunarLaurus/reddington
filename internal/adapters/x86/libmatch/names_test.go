package libmatch

import (
	"bytes"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/coff"
	"reddington/internal/adapters/x86/omf"
	"reddington/internal/adapters/x86/x86fixture"
)

const progBase = 0x1000

// program is a flat run of bytes at progBase, served as the window of the matcher.
func program(size int) []byte { return bytes.Repeat([]byte{0xcc}, size) }

func windowOf(prog []byte) Window {
	return func(start uint32) []byte {
		if start < progBase || int(start-progBase) >= len(prog) {
			return nil
		}
		return prog[start-progBase:]
	}
}

// body returns n distinct bytes seeded by tag, so no two bodies of one test are equal.
func body(tag byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = tag + byte(i*7)
	}
	b[0] = 0x55
	return b
}

func candidates(t *testing.T, funcs ...x86fixture.Func) []Candidate {
	t.Helper()
	obj, err := coff.Parse(x86fixture.COFF(funcs))
	if err != nil {
		t.Fatal(err)
	}
	return Candidates("a.obj", obj)
}

func rowsOf(r Result) map[uint32]string {
	out := map[uint32]string{}
	for _, row := range r.Rows {
		out[row.Address] = row.Name
	}
	return out
}

func TestAFunctionIsFoundWhereItsBytesEqualTheProgramOutsideItsRelocations(t *testing.T) {
	code := body(1, 12)
	prog := program(0x100)
	copy(prog[0x10:], code)
	copy(prog[0x10+4:], []byte{0x78, 0x56, 0x34, 0x12}) // the linker filled the relocation
	got := Match([]uint32{0x1010, 0x1050}, windowOf(prog), candidates(t,
		x86fixture.Func{Name: "_f", Code: code, Fixups: []int{4}}))
	if rows := rowsOf(got); len(rows) != 1 || rows[0x1010] != "_f" {
		t.Fatalf("rows = %v, lines = %v", rows, got.Lines)
	}
}

func TestAFunctionBelowEightBytesIsLeftOutUnlessItIsTheWholeSection(t *testing.T) {
	small := body(2, 5)
	prog := program(0x100)
	copy(prog[0x10:], small)
	copy(prog[0x40:], body(3, 10))
	starts := []uint32{0x1010, 0x1040}
	// Two functions in one section: the small one is no whole section, so it is not searched.
	got := Match(starts, windowOf(prog), candidates(t,
		x86fixture.Func{Name: "_small", Code: small}, x86fixture.Func{Name: "_big", Code: body(3, 10)}))
	if rows := rowsOf(got); len(rows) != 1 || rows[0x1040] != "_big" {
		t.Fatalf("rows = %v", rows)
	}
	// Alone in its section the same small function is a whole section, which counts.
	got = Match(starts, windowOf(prog), candidates(t, x86fixture.Func{Name: "_small", Code: small}))
	if rows := rowsOf(got); len(rows) != 1 || rows[0x1010] != "_small" {
		t.Fatalf("whole section: rows = %v", rows)
	}
}

func TestAFunctionThatFitsTwoStartsIsLeftOut(t *testing.T) {
	code := body(4, 10)
	prog := program(0x100)
	copy(prog[0x10:], code)
	copy(prog[0x50:], code)
	got := Match([]uint32{0x1010, 0x1050}, windowOf(prog), candidates(t, x86fixture.Func{Name: "_twice", Code: code}))
	if len(got.Rows) != 0 {
		t.Fatalf("rows = %v", got.Rows)
	}
}

func TestTheCallersRelocationNamesTheOneOfTwoFunctionsThatFitAStart(t *testing.T) {
	same := body(5, 10)
	caller := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	prog := program(0x100)
	copy(prog[0x10:], same)
	copy(prog[0x40:], caller)
	// The caller's call at 0x1043 lands on 0x1010: displacement 0x1010 - 0x1048.
	copy(prog[0x40+4:], []byte{0xc8, 0xff, 0xff, 0xff})
	starts := []uint32{0x1010, 0x1040}
	cands := candidates(t,
		x86fixture.Func{Name: "_one", Code: same},
		x86fixture.Func{Name: "_two", Code: same},
		x86fixture.Func{Name: "_caller", Code: caller, Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_two", Rel: true}}})
	got := Match(starts, windowOf(prog), cands)
	if rows := rowsOf(got); rows[0x1010] != "_two" || rows[0x1040] != "_caller" || len(rows) != 2 {
		t.Fatalf("rows = %v, lines = %v", rows, got.Lines)
	}
	// Without a caller that names one of them, neither is taken.
	got = Match(starts[:1], windowOf(prog), candidates(t,
		x86fixture.Func{Name: "_one", Code: same}, x86fixture.Func{Name: "_two", Code: same}))
	if len(got.Rows) != 0 || !strings.Contains(strings.Join(got.Lines, "\n"), "matches several functions, left out: _one _two") {
		t.Fatalf("rows = %v, lines = %v", got.Rows, got.Lines)
	}
}

func TestAFunctionWhoseCallNamesAFunctionPlacedElsewhereIsDropped(t *testing.T) {
	callee := body(6, 10)
	caller := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	funcs := []x86fixture.Func{
		{Name: "_callee", Code: callee},
		{Name: "_caller", Code: caller, Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_callee", Rel: true}}},
	}
	starts := []uint32{0x1010, 0x1040}
	prog := program(0x100)
	copy(prog[0x10:], callee)
	copy(prog[0x40:], caller)

	// The call lands on 0x1010, where the table puts _callee: both are kept.
	copy(prog[0x40+4:], []byte{0xc8, 0xff, 0xff, 0xff})
	got := Match(starts, windowOf(prog), candidates(t, funcs...))
	if rows := rowsOf(got); len(rows) != 2 {
		t.Fatalf("right target: rows = %v, lines = %v", rows, got.Lines)
	}

	// The call lands on 0x1080, not on _callee: the shape matched by chance, so _caller is dropped and _callee stays.
	copy(prog[0x40+4:], []byte{0x38, 0x00, 0x00, 0x00})
	got = Match(starts, windowOf(prog), candidates(t, funcs...))
	rows := rowsOf(got)
	if len(rows) != 1 || rows[0x1010] != "_callee" {
		t.Fatalf("wrong target: rows = %v, lines = %v", rows, got.Lines)
	}
	if want := "0x00001040 _caller left out: a call in it names a function that the table puts elsewhere"; !contains(got.Lines, want) {
		t.Fatalf("lines = %v, want %q", got.Lines, want)
	}
}

func contains(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

func TestASymbolWithoutTheFunctionTypeIsNotAFunction(t *testing.T) {
	obj, err := coff.Parse(x86fixture.COFF([]x86fixture.Func{{Name: "_f", Code: body(7, 12)}}))
	if err != nil {
		t.Fatal(err)
	}
	obj.Publics[0].Untyped = true
	if got := Candidates("a.obj", obj); len(got) != 0 {
		t.Fatalf("candidates = %v", got)
	}
}

func TestAnOMFLibraryFunctionIsFoundWithItsFixupBytesLeftOut(t *testing.T) {
	code := body(8, 12)
	data := x86fixture.OMF([]x86fixture.Func{{Name: "_g", Code: code, Fixups: []int{4}}})
	obj, err := omf.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	prog := program(0x100)
	copy(prog[0x20:], code)
	copy(prog[0x20+4:], []byte{1, 2, 3, 4})
	got := Match([]uint32{0x1020}, windowOf(prog), Candidates("g.obj", obj))
	if rows := rowsOf(got); len(rows) != 1 || rows[0x1020] != "_g" {
		t.Fatalf("rows = %v, lines = %v", rows, got.Lines)
	}
}

func TestASmallFunctionIsNamedByTheVerifiedCallerThatCallsIt(t *testing.T) {
	small := []byte{0x33, 0xc0, 0xc3, 0x90, 0x90} // under the 8-byte floor and not a section of its own
	caller := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	funcs := []x86fixture.Func{
		{Name: "_small", Code: small},
		{Name: "_caller", Code: caller, Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_small", Rel: true}}},
	}
	prog := program(0x100)
	copy(prog[0x10:], small)
	copy(prog[0x40:], caller)
	copy(prog[0x40+4:], []byte{0xc8, 0xff, 0xff, 0xff}) // the call lands on 0x1010
	starts := []uint32{0x1010, 0x1040}
	cands := candidates(t, funcs...)

	if rows := rowsOf(Match(starts, windowOf(prog), cands)); len(rows) != 1 || rows[0x1040] != "_caller" {
		t.Fatalf("first pass only: rows = %v", rows)
	}
	got := MatchWith(starts, windowOf(prog), cands, Options{Callees: true})
	if rows := rowsOf(got); len(rows) != 2 || rows[0x1010] != "_small" || rows[0x1040] != "_caller" {
		t.Fatalf("second pass: rows = %v, lines = %v", rows, got.Lines)
	}
	if got.Rows[0].Address > got.Rows[1].Address {
		t.Fatalf("rows are not in address order: %v", got.Rows)
	}

	// The landing place is not a start of the table: nothing is named there.
	if rows := rowsOf(MatchWith(starts[1:], windowOf(prog), cands, Options{Callees: true})); len(rows) != 1 {
		t.Fatalf("not a start: rows = %v", rows)
	}
	// The bytes there are not the library function's: nothing is named.
	other := program(0x100)
	copy(other[0x10:], []byte{0x31, 0xdb, 0xc3, 0x90, 0x90})
	copy(other[0x40:], caller)
	copy(other[0x40+4:], []byte{0xc8, 0xff, 0xff, 0xff})
	if rows := rowsOf(MatchWith(starts, windowOf(other), cands, Options{Callees: true})); len(rows) != 1 {
		t.Fatalf("other bytes: rows = %v", rows)
	}
}
