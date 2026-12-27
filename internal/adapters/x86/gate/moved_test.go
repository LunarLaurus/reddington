package gate

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// movedCase is one object function and one target layout of it.
type movedCase struct {
	fn     x86fixture.Func
	target []byte
	labels []x86fixture.Func // the rest of the function, from its local labels on
	size   int               // the function list's size: the target's bytes at the function; 0 is the object's length
}

// far is where the moved block lies in the target, as an offset from the function at 0x401000.
const far = 0x40

// rel32 writes the displacement of a 4-byte relative field at offset at that has to reach offset to.
func rel32(code []byte, at, to int) {
	binary.LittleEndian.PutUint32(code[at:], uint32(to-at-4)) //nolint:gosec // G115: a displacement is a 32-bit two's complement number
}

func put(code []byte, at int, b ...byte) { copy(code[at:], b) }

// branchy is: test ecx,ecx; je L; mov eax,1; ret; L: call fn_00401080; xor eax,eax; ret.
func branchy() x86fixture.Func {
	return x86fixture.Func{Name: "?f@@YAHXZ", Refs: []x86fixture.Ref{{Offset: 0x0d, Symbol: "?fn_00401080@@YAHXZ", Rel: true}}, Code: []byte{
		0x85, 0xc9, 0x74, 0x08, 0xb8, 1, 0, 0, 0, 0xc3, 0x90, 0x90,
		0xe8, 0, 0, 0, 0, 0x33, 0xc0, 0xc3, 0x90, 0x90}}
}

// movedAway is the target of branchy with the block L at far: the jump became a long one.
func movedAway() []byte {
	c := make([]byte, 0x90)
	put(c, 0, 0x85, 0xc9, 0x0f, 0x84, 0, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3)
	rel32(c, 4, far)
	put(c, far, 0xe8, 0, 0, 0, 0, 0x33, 0xc0, 0xc3)
	rel32(c, far+1, 0x80)
	return c
}

func movedCheck(t *testing.T, c movedCase, on bool) Verdict {
	t.Helper()
	cfg := workspace(t, c.target, "int f();")
	cfg.ObjFormat, cfg.Function.Flags, cfg.SymbolsFromNames, cfg.MovedBlocks = "coff", "/O2", true, on
	funcs := append([]x86fixture.Func{c.fn}, c.labels...)
	cfg.Function.Size = 0
	for _, f := range funcs {
		cfg.Function.Size += len(f.Code)
	}
	if c.size > 0 {
		cfg.Function.Size = c.size
	}
	v, err := Check(context.Background(), cfg, &stubRunner{object: x86fixture.COFF(funcs)})
	if err != nil {
		t.Fatal(err)
	}
	if v.Same {
		t.Fatalf("a function with moved blocks is never SAME: %+v", v)
	}
	return v
}

func TestAFunctionWithAMovedBlockIsMovedAndNotSame(t *testing.T) {
	v := movedCheck(t, movedCase{fn: branchy(), target: movedAway(), size: 14}, true)
	if !v.Moved || v.Masked != 0 || v.Resolved != 1 || !strings.Contains(v.Reason, "22 bytes in 2 pieces") {
		t.Errorf("verdict %+v", v)
	}
	if v = movedCheck(t, movedCase{fn: branchy(), target: movedAway(), size: 14}, false); v.Moved || strings.Contains(v.Reason, "moved") {
		t.Errorf("without the option: verdict %+v", v)
	}
}

func TestOnlyTheJumpsBetweenBlocksMayChange(t *testing.T) {
	inverted := make([]byte, 0x90) // jne to the other block, which moved instead
	put(inverted, 0, 0x85, 0xc9, 0x75, far-4, 0xe8, 0, 0, 0, 0, 0x33, 0xc0, 0xc3)
	rel32(inverted, 5, 0x80)
	put(inverted, far, 0xb8, 1, 0, 0, 0, 0xc3)
	joined := movedAway() // the ret after mov eax,1 is reached by an added jump
	put(joined, 13, 0xe9, 0, 0, 0, 0)
	rel32(joined, 14, 0x60)
	put(joined, 0x60, 0xc3)
	for name, c := range map[string]movedCase{
		"an inverted jump": {fn: branchy(), target: inverted, size: 12},
		"an added jump":    {fn: branchy(), target: joined, size: 18},
	} {
		if v := movedCheck(t, c, true); !v.Moved {
			t.Errorf("%s: verdict %+v", name, v)
		}
	}
}

func TestAnyOtherChangeIsADifference(t *testing.T) {
	edit := func(f func([]byte)) []byte {
		c := movedAway()
		f(c)
		return c
	}
	other := branchy()
	other.Refs = []x86fixture.Ref{{Offset: 0x0d, Symbol: "?somewhere@@YAHXZ", Rel: true}}
	unreached := branchy()
	unreached.Code = append(unreached.Code, 0x40, 0xc3)       // inc eax; ret, which nothing reaches
	twice := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{ // test ecx,ecx; je L; inc eax; ret; L: inc eax; ret
		0x85, 0xc9, 0x74, 0x02, 0x40, 0xc3, 0x40, 0xc3}}
	once := make([]byte, 0x90) // both branches of the target reach the same block
	put(once, 0, 0x85, 0xc9, 0x74, 0x00, 0x40, 0xc3)
	for name, c := range map[string]struct {
		movedCase
		says string
	}{
		"a constant":                            {movedCase{fn: branchy(), target: edit(func(c []byte) { c[9] = 2 })}, "0x00401008 differs"},
		"the moved block's code":                {movedCase{fn: branchy(), target: edit(func(c []byte) { c[far+5] = 0x31 })}, "0x00401045 differs"},
		"the callee":                            {movedCase{fn: branchy(), target: edit(func(c []byte) { c[far+1]++ })}, "another value"},
		"an inverted jump, same successors":     {movedCase{fn: branchy(), target: edit(func(c []byte) { c[3] = 0x85 })}, "differs"},
		"another condition":                     {movedCase{fn: branchy(), target: edit(func(c []byte) { c[3] = 0x82 })}, "0x00401002 differs"},
		"a jump into the middle":                {movedCase{fn: branchy(), target: edit(func(c []byte) { rel32(c, 4, far+5) })}, "differs"},
		"a jump out of the image":               {movedCase{fn: branchy(), target: edit(func(c []byte) { rel32(c, 4, 0x700000) })}, "no code"},
		"a circle of jumps":                     {movedCase{fn: branchy(), target: edit(func(c []byte) { put(c, far, 0xeb, 0xfe) })}, "circle"},
		"an unknown callee is not masked":       {movedCase{fn: other, target: movedAway()}, "cannot be resolved"},
		"code that nothing in the target holds": {movedCase{fn: unreached, target: movedAway()}, "no counterpart"},
		"one block for two":                     {movedCase{fn: twice, target: once}, "two places"},
	} {
		v := movedCheck(t, c.movedCase, true)
		if v.Moved || !strings.Contains(v.Reason, c.says) {
			t.Errorf("%s: verdict %+v, want one that says %q", name, v, c.says)
		}
	}
}

func TestEverySingleBitOfTheTargetIsChecked(t *testing.T) {
	base := movedAway()
	for i := range base {
		inside := i < 14 || (i >= far && i < far+8)
		if !inside {
			continue
		}
		for bit := range 8 {
			c := movedAway()
			c[i] ^= 1 << bit
			if v := movedCheck(t, movedCase{fn: branchy(), target: c, size: 14}, true); v.Moved {
				t.Errorf("byte %#x bit %d changed and the function still counts as moved: %s", i, bit, v.Reason)
			}
		}
	}
}

// switchy is: mov cl,[eax+I]; jmp [ecx*4+T], then two cases, the jump table T and the byte table I.
func switchy(target []byte) movedCase {
	label := func(name string, refs []x86fixture.Ref, code ...byte) x86fixture.Func {
		return x86fixture.Func{Name: name, Static: true, Refs: refs, Code: code}
	}
	return movedCase{
		fn: x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x8a, 0x88, 0, 0, 0, 0, 0xff, 0x24, 0x8d, 0, 0, 0, 0},
			Refs: []x86fixture.Ref{{Offset: 2, Symbol: "$I"}, {Offset: 9, Symbol: "$T"}}},
		labels: []x86fixture.Func{
			label("$L0", nil, 0x40, 0xc3),
			label("$L1", nil, 0x48, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90),
			label("$T", []x86fixture.Ref{{Offset: 0, Symbol: "$L0"}, {Offset: 4, Symbol: "$L1"}}, 0, 0, 0, 0, 0, 0, 0, 0),
			label("$I", nil, 0, 1, 1, 0),
		},
		target: target,
		size:   0x11, // the code and its int3 padding; the tables lie behind it
	}
}

// switched is the target of switchy: the tables stay behind the function and case 1 moved to far.
func switched() []byte {
	c := make([]byte, 0x90)
	put(c, 0, 0x8a, 0x88, 0, 0, 0, 0, 0xff, 0x24, 0x8d, 0, 0, 0, 0, 0x40, 0xc3)
	put(c, 0x20, 0, 1, 1, 0)
	addr := func(at, to int) { binary.LittleEndian.PutUint32(c[at:], 0x401000+uint32(to)) } //nolint:gosec // G115: a small offset
	addr(2, 0x20)
	addr(9, 0x18)
	addr(0x18, 0x0d)
	addr(0x1c, far)
	put(c, 0x0f, 0xcc, 0xcc)
	put(c, far, 0x48, 0xc3)
	return c
}

func TestAJumpTableIsFollowed(t *testing.T) {
	if v := movedCheck(t, switchy(switched()), true); !v.Moved {
		t.Fatalf("verdict %+v", v)
	}
	for name, edit := range map[string]func([]byte){
		"an entry number": func(c []byte) { c[0x22] = 0 },
		"swapped entries": func(c []byte) { copy(c[0x18:], append(append([]byte(nil), c[0x1c:0x20]...), c[0x18:0x1c]...)) },
		"a moved case":    func(c []byte) { c[far] = 0x40 },
		"the index":       func(c []byte) { c[8] = 0x85 },
	} {
		c := switched()
		edit(c)
		if v := movedCheck(t, switchy(c), true); v.Moved {
			t.Errorf("%s changed: verdict %+v", name, v)
		}
	}
}

func TestATailJumpHasToGoToTheSameFunction(t *testing.T) {
	fn := x86fixture.Func{Name: "?f@@YAHXZ", Refs: []x86fixture.Ref{{Offset: 4, Symbol: "?fn_00401080@@YAHXZ", Rel: true}},
		Code: []byte{0x74, 0x01, 0x40, 0xe9, 0, 0, 0, 0}} // je L; inc eax; L: jmp fn_00401080
	target := func(to int) []byte {
		c := make([]byte, 0x90)
		put(c, 0, 0x75, far-2, 0xe9, 0, 0, 0, 0) // jne to the inc; jmp
		rel32(c, 3, to)
		put(c, far, 0x40, 0xeb, 0xff&(2-far-3)) // inc eax; jmp back to the jump
		return c
	}
	if v := movedCheck(t, movedCase{fn: fn, target: target(0x80), size: 7}, true); !v.Moved {
		t.Errorf("verdict %+v", v)
	}
	short := make([]byte, 0x90) // the same with a 2-byte jump, and the inc in its place
	put(short, 0, 0x74, 0x01, 0x40, 0xeb, 0x7b)
	if v := movedCheck(t, movedCase{fn: fn, target: short, size: 5}, true); !v.Moved {
		t.Errorf("a short tail jump: verdict %+v", v)
	}
	short[4]--
	if v := movedCheck(t, movedCase{fn: fn, target: short, size: 5}, true); v.Moved {
		t.Errorf("a short tail jump to another place: verdict %+v", v)
	}
	if v := movedCheck(t, movedCase{fn: fn, target: target(0x84), size: 7}, true); v.Moved {
		t.Errorf("a jump to another function: verdict %+v", v)
	}
}

// tabled is switchy with a gap of n bytes in front of its jump table, filled as given.
func tabled(gap ...byte) movedCase {
	c := switchy(switched())
	c.labels[1].Code = append([]byte{0x48, 0xc3}, gap...)
	return c
}

func TestTheGapInFrontOfAJumpTableIsNoCode(t *testing.T) {
	// the code before the table is 0x11 bytes long, so 3 or 7 bytes lead to a multiple of four
	for name, gap := range map[string][]byte{
		"lea ecx,[ecx+0]": {0x8d, 0x49, 0x00}, "lea esp,[esp+0]": {0x8d, 0xa4, 0x24, 0, 0, 0, 0}, "mov edi,edi behind a nop": {0x90, 0x8b, 0xff},
	} {
		if v := movedCheck(t, tabled(gap...), true); !v.Moved {
			t.Errorf("%s: verdict %+v", name, v)
		}
	}
	for name, gap := range map[string][]byte{
		"an instruction that does something": {0x8d, 0x49, 0x01}, "a gap that does not reach the table": {0x8b, 0xff, 0x40},
		"another register": {0x8d, 0x40, 0x00}, "code behind the filling": {0x8b, 0xff, 0x40, 0xc3, 0x90, 0x90, 0x90},
	} {
		if v := movedCheck(t, tabled(gap...), true); v.Moved {
			t.Errorf("%s was taken for padding: %+v", name, v)
		}
	}
	unreached := branchy() // the same filling where no table follows
	put(unreached.Code, 10, 0x8b, 0xff)
	if v := movedCheck(t, movedCase{fn: unreached, target: movedAway()}, true); v.Moved {
		t.Errorf("filling without a table: %+v", v)
	}
}

func TestZerosInFrontOfAMovedJumpTableAreItsAlignment(t *testing.T) {
	listed := func(edit func([]byte)) movedCase {
		c := switched()                                                                         // the code ends at 0x0f; the table moves up to 0x10
		addr := func(at, to int) { binary.LittleEndian.PutUint32(c[at:], 0x401000+uint32(to)) } //nolint:gosec // G115: a small offset
		addr(9, 0x10)
		addr(0x10, 0x0d)
		addr(0x14, far)
		c[0x0f] = 0
		edit(c)
		m := switchy(c)
		m.size = 0x18
		return m
	}
	if v := movedCheck(t, listed(func([]byte) {}), true); !v.Moved {
		t.Errorf("one zero in front of the table: verdict %+v", v)
	}
	if v := movedCheck(t, listed(func(c []byte) { c[0x0f] = 1 }), true); v.Moved {
		t.Errorf("a byte that is not zero: verdict %+v", v)
	}
	zeros := movedAway() // zeros with no table behind them are code that nothing compared
	put(zeros, 14, 0, 0)
	if v := movedCheck(t, movedCase{fn: branchy(), target: zeros, size: 16}, true); v.Moved {
		t.Errorf("zeros without a table: verdict %+v", v)
	}
}
