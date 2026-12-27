package gate

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/object"
)

// Some programs were rearranged after linking: a tool that knew which code runs often moved the rarely used basic blocks of
// each function to another part of the image, and left the instructions alone. The compiler never wrote such a function in
// that order, so a comparison byte by byte in place always fails. compareMoved asks the weaker question that can still be
// answered exactly: do both functions run the same instructions, whatever block lies where?
//
// It walks both functions from their entries at once and pairs instructions one to one. What is allowed to differ is only
// what such a tool has to change:
//
//   - an unconditional jump inside the function may be missing or added on either side;
//   - a conditional jump may be inverted, with its two successors exchanged;
//   - the length and displacement of a jump inside the function, and the entries of a jump table, follow from the pairing;
//   - a jump out of the function may have the short or the long form, but goes to the same function.
//
// Every other instruction must have the same bytes, with every fixup resolved and compared. Nothing is ever masked here.

// maxJumpChain is how many unconditional jumps in a row the walk follows before it gives up.
const maxJumpChain = 64

// moved is one walk. Object positions are offsets inside f.Bytes, target positions are addresses.
type moved struct {
	obj    *object.Object
	f      object.Function
	img    imageReader
	syms   symbolResolver
	tables *dataTables

	target  map[int]uint32  // object position of an instruction -> its address in the target
	object  map[uint32]int  // the reverse: the pairing is one to one
	covered []bool          // object bytes the walk accounted for
	pieces  map[uint32]int  // target address -> length of each compared instruction or table entry
	index   *indexTable     // the byte table loaded last, until the jump that uses it
	sites   int             // fixups compared
	entry   uint32          // the target address of the function under test
	tableAt map[uint32]bool // target addresses of jump tables
	jumps   map[uint32]int  // target address -> length of each unconditional jump the walk followed
	learn   *learner        // set when the walk finds out what the names stand for instead of checking them
}

// indexTable is a table of bytes that selects the entry of a jump table: where it lies on both sides, and the address of the
// instruction that loads from it. Only the jump table compares it, so one that no jump table uses is a difference.
type indexTable struct {
	at     int
	target uint32
	site   uint32
}

// pair is a place in the object's function and the place in the target it has to equal.
type pair struct {
	at     int
	target uint32
}

// compareMoved reports whether f equals the function at address in the target apart from where its blocks lie. size is the
// function list's size: every target byte in it must be part of what the walk compared. When f does not equal the target,
// the text says at which target address it stopped and why.
func compareMoved(obj *object.Object, f object.Function, address uint32, size int, img imageReader,
	syms symbolResolver) (string, int, bool) {
	return walkMoved(obj, f, address, size, img, syms, nil)
}

// walkMoved is the walk of compareMoved. With a learner, a name that spells an address is not checked but learned.
func walkMoved(obj *object.Object, f object.Function, address uint32, size int, img imageReader, syms symbolResolver,
	learn *learner) (string, int, bool) {
	m := &moved{obj: obj, f: f, img: img, syms: syms, learn: learn, tables: newDataTables(), target: map[int]uint32{},
		object: map[uint32]int{}, covered: make([]bool, len(f.Bytes)), pieces: map[uint32]int{}, entry: address,
		jumps: map[uint32]int{}, tableAt: map[uint32]bool{}}
	// A pointer into the function anywhere but its entry has no fixed place in the target once its blocks moved.
	m.tables.inline.moved = &movedFunction{segment: f.Segment, offset: f.Offset, size: uint32(len(f.Bytes)), name: f.Name} //nolint:gosec // G115: a function is at most MaxFunctionSize bytes
	work := []pair{{0, address}}
	for len(work) > 0 {
		next := work[len(work)-1]
		work = work[:len(work)-1]
		more, fault := m.path(next)
		if fault == "" && m.index != nil {
			// The reference was never compared: only a jump table that uses it compares what it points at.
			fault = fmt.Sprintf("the instruction at 0x%08x refers to the function's own code, and no jump table uses it", m.index.site)
		}
		if fault != "" {
			return fault, 0, false
		}
		work = append(work, more...)
	}
	if at := m.leftOver(); at >= 0 {
		return fmt.Sprintf("the object's code at offset %d has no counterpart in the target", at), 0, false
	}
	if m.tables.inline.masked > 0 {
		return "inline code that the function calls has a reference the gate cannot resolve", 0, false
	}
	if fault := m.listedRange(address, size); fault != "" {
		return fault, 0, false
	}
	n, runs := m.extent()
	return fmt.Sprintf("%d bytes in %d pieces from 0x%08x equal, apart from where the blocks lie (resolved %d, masked 0)",
		n, runs, address, m.sites), m.sites, true
}

// path follows one path until it ends or meets a paired instruction. It returns the places its branches lead to.
func (m *moved) path(p pair) ([]pair, string) {
	var more []pair
	m.index = nil
	for {
		at, fault := m.skipObjectJumps(p.at)
		if fault != "" {
			return nil, fault
		}
		x, err := x86asm.Decode(m.f.Bytes[at:], 32)
		if err != nil || at+x.Len > len(m.f.Bytes) {
			return nil, fmt.Sprintf("the object's code at offset %d cannot be decoded", at)
		}
		fixups := m.fixupsIn(at, x.Len)
		if _, rel := x.Args[0].(x86asm.Rel); rel && !plainBranch(x) {
			return nil, fmt.Sprintf("the object's jump at offset %d has an operand or address size the walk does not follow", at)
		}
		if _, rel := x.Args[0].(x86asm.Rel); rel && x.Op == x86asm.CALL && len(fixups) == 0 {
			// Equal bytes in a moved block reach another place: the walk cannot say where the call goes.
			return nil, fmt.Sprintf("the object's call at offset %d has no relocation", at)
		}
		tail, isTail := m.tailJump(at, x, fixups, p.target)
		to, fault := m.skipTargetJumps(p.target, tail, isTail)
		if fault != "" {
			return nil, fault
		}
		if seen, ok := m.target[at]; ok {
			if seen != to {
				return nil, fmt.Sprintf("the instruction at 0x%08x is the counterpart of code that also equals 0x%08x", to, seen)
			}
			return more, ""
		}
		if _, ok := m.object[to]; ok {
			return nil, fmt.Sprintf("the instruction at 0x%08x is the counterpart of two places in the object", to)
		}
		m.target[at], m.object[to] = to, at
		m.cover(at, x.Len)
		y, raw, fault := m.decodeTarget(to)
		if fault != "" {
			return nil, fault
		}
		m.pieces[to] = y.Len
		if isTail {
			// The jump out of the function: the tool may have picked the short or the long form, so what counts is where it goes.
			rel, ok := y.Args[0].(x86asm.Rel)
			if y.Op != x86asm.JMP || !ok || !plainBranch(y) || to+uint32(y.Len)+uint32(rel) != tail { //nolint:gosec // G115: 32-bit address arithmetic
				return nil, differs(to)
			}
			m.sites++
			return more, verifyInline(m.obj, fixups[0].Symbol, tail, m.img, m.syms, m.tables.inline)
		}

		if rel, ok := x.Args[0].(x86asm.Rel); ok && len(fixups) == 0 && x.Op != x86asm.CALL {
			// A conditional jump inside the function: skipObjectJumps took the unconditional ones.
			there, ok := y.Args[0].(x86asm.Rel)
			if !ok || !plainBranch(y) {
				return nil, differs(to)
			}
			taken, fall := at+x.Len+int(rel), at+x.Len
			targetTaken, targetFall := to+uint32(y.Len)+uint32(there), to+uint32(y.Len) //nolint:gosec // G115: 32-bit address arithmetic
			switch {
			case x.Op == y.Op:
			case inverse[x.Op] == y.Op && y.Op != 0:
				targetTaken, targetFall = targetFall, targetTaken
			default:
				return nil, differs(to)
			}
			if taken < 0 || taken >= len(m.f.Bytes) || fall >= len(m.f.Bytes) {
				return nil, fmt.Sprintf("the object's jump at offset %d leaves the function without a relocation", at)
			}
			more = append(more, pair{taken, targetTaken})
			p = pair{fall, targetFall}
			continue
		}
		if x.Len != y.Len {
			return nil, differs(to)
		}
		entries, fault := m.instruction(at, to, x, raw[:y.Len], fixups)
		if fault != "" {
			return nil, fault
		}
		if entries != nil {
			return append(more, entries...), ""
		}
		if ends(x) {
			return more, ""
		}
		if at+x.Len >= len(m.f.Bytes) {
			return nil, fmt.Sprintf("the object's code runs off its end after offset %d", at)
		}
		p = pair{at + x.Len, to + uint32(x.Len)} //nolint:gosec // G115: an instruction is at most 15 bytes
	}
}

// inverse pairs each conditional jump with its opposite. A loop, jecxz and the like have none.
var inverse = map[x86asm.Op]x86asm.Op{
	x86asm.JA: x86asm.JBE, x86asm.JBE: x86asm.JA, x86asm.JAE: x86asm.JB, x86asm.JB: x86asm.JAE,
	x86asm.JE: x86asm.JNE, x86asm.JNE: x86asm.JE, x86asm.JG: x86asm.JLE, x86asm.JLE: x86asm.JG,
	x86asm.JGE: x86asm.JL, x86asm.JL: x86asm.JGE, x86asm.JNO: x86asm.JO, x86asm.JO: x86asm.JNO,
	x86asm.JNP: x86asm.JP, x86asm.JP: x86asm.JNP, x86asm.JNS: x86asm.JS, x86asm.JS: x86asm.JNS,
}

func differs(at uint32) string { return fmt.Sprintf("the instruction at 0x%08x differs", at) }

// plainBranch reports whether x has the 32-bit operand and address size. With an operand-size prefix a jump cuts its
// destination to 16 bits, and with an address-size prefix a loop counts in cx: the walk follows neither.
func plainBranch(x x86asm.Inst) bool { return x.DataSize == 32 && x.AddrSize == 32 }

// ends reports whether control never runs into the instruction that follows x.
func ends(x x86asm.Inst) bool {
	switch x.Op {
	case x86asm.RET, x86asm.LRET, x86asm.JMP, x86asm.LJMP, x86asm.IRET, x86asm.IRETD, x86asm.HLT, x86asm.UD2:
		return true
	}
	return false
}

// skipObjectJumps follows unconditional jumps inside the function.
func (m *moved) skipObjectJumps(at int) (int, string) {
	for range maxJumpChain {
		if at < 0 || at >= len(m.f.Bytes) {
			return 0, "the object's code leaves the function without a relocation"
		}
		x, err := x86asm.Decode(m.f.Bytes[at:], 32)
		if err != nil || x.Op != x86asm.JMP || len(m.fixupsIn(at, x.Len)) > 0 || !plainBranch(x) {
			return at, "" // an undecodable place, or a jump the walk does not follow, is reported by the caller
		}
		rel, ok := x.Args[0].(x86asm.Rel)
		if !ok {
			return at, ""
		}
		m.cover(at, x.Len)
		at += x.Len + int(rel)
	}
	return 0, "the object's code jumps in a circle"
}

// skipTargetJumps follows unconditional jumps in the target. When the object's instruction is itself a jump out of the
// function, the jump that goes to the same place is its counterpart and is not followed.
func (m *moved) skipTargetJumps(at, tail uint32, isTail bool) (uint32, string) {
	for range maxJumpChain {
		y, _, fault := m.decodeTarget(at)
		if fault != "" {
			return 0, fault
		}
		rel, ok := y.Args[0].(x86asm.Rel)
		if y.Op != x86asm.JMP || !ok {
			return at, ""
		}
		if !plainBranch(y) {
			return 0, fmt.Sprintf("the target's jump at 0x%08x has an operand or address size the walk does not follow", at)
		}
		to := at + uint32(y.Len) + uint32(rel) //nolint:gosec // G115: 32-bit address arithmetic
		if isTail && to == tail {
			return at, ""
		}
		if at == m.entry {
			// Followed, a jump at the entry would let a function's source pass at any address that jumps to that function.
			return 0, fmt.Sprintf("the target's function at 0x%08x starts with a jump, which the walk does not follow", at)
		}
		m.jumps[at] = y.Len
		at = to
	}
	return 0, fmt.Sprintf("the target's code at 0x%08x jumps in a circle", at)
}

// listedRange checks the size bytes of the target at address that the function list gives the function: each must be part
// of an instruction or table the walk compared, part of a jump it followed, or nop or int3 padding after the last such byte.
// A byte that is none of these is target code the walk never reached, so the source would equal only part of the function.
func (m *moved) listedRange(address uint32, size int) string {
	held := make([]bool, size)
	mark := func(at uint32, n int) {
		for i := range n {
			if off := int64(at) + int64(i) - int64(address); off >= 0 && off < int64(size) {
				held[off] = true
			}
		}
	}
	for at, n := range m.pieces {
		mark(at, n)
	}
	for at, n := range m.jumps {
		mark(at, n)
	}
	raw, err := m.img.ReadAt(address, size)
	if err != nil {
		return fmt.Sprintf("the target holds no %d bytes at 0x%08x, the size the function list gives", size, address)
	}
	// The tool puts zeros between the code it moved together and a jump table behind it, up to a multiple of four.
	for at, n := range m.pieces {
		off := int64(at) - int64(address)
		for i := off - 1; n == 4 && m.tableAt[at] && at%4 == 0 && i >= max(0, off-3) && i < int64(size) && !held[i] && raw[i] == 0; i-- {
			held[i] = true
		}
	}
	end := size
	for end > 0 && !held[end-1] && (raw[end-1] == 0x90 || raw[end-1] == 0xcc) {
		end--
	}
	for i := range end {
		if !held[i] {
			return fmt.Sprintf("the target's byte at 0x%08x, inside the %d bytes the function list gives, is neither compared, "+
				"a followed jump nor padding", address+uint32(i), size) //nolint:gosec // G115: i is below a function's size
		}
	}
	return ""
}

// tailJump returns where the object's jump out of the function goes, when x at offset at is one: jmp rel32 whose field is a
// relative fixup to a known symbol, with nothing added to it. Any other jump with a fixup is compared byte for byte.
func (m *moved) tailJump(at int, x x86asm.Inst, fixups []object.Fixup, target uint32) (uint32, bool) {
	if _, ok := x.Args[0].(x86asm.Rel); !ok || x.Op != x86asm.JMP || len(fixups) != 1 {
		return 0, false
	}
	fx := fixups[0]
	if !fx.Relative || fx.Width != 4 || int(fx.Offset) != at+x.Len-4 || fx.Symbol == "" ||
		binary.LittleEndian.Uint32(m.f.Bytes[fx.Offset:])+fx.Displacement != 0 {
		return 0, false
	}
	if m.learn != nil && m.learn.names(fx.Symbol) {
		addr, ok := m.learn.leaving(m, target)
		return addr, ok && m.learn.take(fx.Symbol, addr) == ""
	}
	addr, ok := m.syms.resolve(fx.Symbol)
	return addr, ok
}

func (m *moved) decodeTarget(at uint32) (x86asm.Inst, []byte, string) {
	raw, err := m.img.ReadAt(at, 16)
	for n := 15; err != nil && n > 0; n-- { // the last instructions of the section
		raw, err = m.img.ReadAt(at, n)
	}
	if err != nil {
		return x86asm.Inst{}, nil, fmt.Sprintf("the target has no code at 0x%08x", at)
	}
	y, err := x86asm.Decode(raw, 32)
	if err != nil {
		return x86asm.Inst{}, nil, fmt.Sprintf("the target's code at 0x%08x cannot be decoded", at)
	}
	return y, raw, ""
}

func (m *moved) fixupsIn(at, n int) []object.Fixup {
	var in []object.Fixup
	for _, fx := range m.f.Fixups {
		if o := int(fx.Offset); o >= at && o < at+n {
			in = append(in, fx)
		}
	}
	return in
}

func (m *moved) cover(at, n int) {
	for i := at; i < at+n && i < len(m.covered); i++ {
		m.covered[i] = true
	}
}

// instruction compares one instruction that is not a jump inside the function: its bytes, with every fixup resolved. For a
// jump through a table it returns the table's entries as places to compare.
func (m *moved) instruction(at int, to uint32, x x86asm.Inst, raw []byte, fixups []object.Fixup) ([]pair, string) {
	fixed := make([]bool, len(raw))
	var entries []pair
	for _, fx := range fixups {
		k := int(fx.Offset) - at
		if fx.Width != 4 || k+4 > len(raw) {
			return nil, fmt.Sprintf("the instruction at 0x%08x has a fixup the gate does not read", to)
		}
		for i := k; i < k+4; i++ {
			fixed[i] = true
		}
		found := binary.LittleEndian.Uint32(raw[k:])
		if fx.Symbol == "" && fx.TargetSegment-1 == m.f.Segment && !fx.Relative {
			// The function's own data: a jump table, or the table of bytes that selects its entry.
			table := int(binary.LittleEndian.Uint32(m.f.Bytes[fx.Offset:])+fx.Displacement) - int(m.f.Offset)
			if table < 0 || table >= len(m.f.Bytes) {
				return nil, fmt.Sprintf("the instruction at 0x%08x refers to the module's code outside the function", to)
			}
			if x.Op == x86asm.JMP {
				var fault string
				if entries, fault = m.jumpTable(table, found, to); fault != "" {
					return nil, fault
				}
				continue
			}
			if m.index != nil {
				return nil, fmt.Sprintf("the instruction at 0x%08x refers to a second table before the first was used", to)
			}
			m.index = &indexTable{table, found, to}
			continue
		}
		if fault := m.fixup(fx, at, to, found); fault != "" {
			return nil, fault
		}
		m.sites++
	}
	for i, b := range raw {
		if !fixed[i] && b != m.f.Bytes[at+i] {
			return nil, differs(to)
		}
	}
	return entries, ""
}

// fixup compares one resolved fixup, whose field holds found in the target.
func (m *moved) fixup(fx object.Fixup, at int, to, found uint32) string {
	site := to - uint32(at) //nolint:gosec // G115: 32-bit address arithmetic: the function's start, had this block not been moved
	if m.learn != nil && m.learn.names(fx.Symbol) {
		return m.learn.take(fx.Symbol, found-(fixupValue(fx, m.f.Bytes, site, 0)))
	}
	addr, known := m.syms.resolve(fx.Symbol)
	if m.tables.inline.moved.symbolInside(fx.Symbol, binary.LittleEndian.Uint32(m.f.Bytes[fx.Offset:])+fx.Displacement) {
		return fmt.Sprintf("the fixup at 0x%08x refers into the function itself, whose blocks lie elsewhere", to+fx.Offset-uint32(at)) //nolint:gosec // G115: 32-bit address arithmetic
	}
	if fx.Symbol != "" && known {
		if want := fixupValue(fx, m.f.Bytes, site, addr); want != found {
			return fmt.Sprintf("the fixup at 0x%08x to %q has another value in the target", site+fx.Offset, fx.Symbol)
		}
		return verifyInline(m.obj, fx.Symbol, addr, m.img, m.syms, m.tables.inline)
	}
	// A string or other data of the module: the usual check, with the target's field where that check looks for it.
	field := make([]byte, len(m.f.Bytes))
	binary.LittleEndian.PutUint32(field[fx.Offset:], found)
	switch res := checkSelfSegment(m.obj, m.f, fx, Function{Address: site}, m.img, field, m.syms, m.tables); {
	case res.outcome == selfBad:
		return res.detail
	case res.outcome == selfSkip || res.masked > 0 || res.zeroBytes > 0:
		return skippedFixup(m.obj, fx, site, known) + " cannot be resolved"
	}
	return ""
}

// jumpTable pairs the entries of the function's jump table with the target's. The object says how many there are: they are
// the fixups into the function that follow each other from the table's start. A byte table loaded before the jump holds
// entry numbers, and is compared as long as its bytes are such numbers.
func (m *moved) jumpTable(at int, target, site uint32) ([]pair, string) {
	bad := fmt.Sprintf("the jump table used at 0x%08x cannot be compared", site)
	var entries []pair
	m.tableAt[target] = true
	for {
		in := m.fixupsIn(at, 4)
		if at < 0 || at+4 > len(m.f.Bytes) || len(in) != 1 || int(in[0].Offset) != at || in[0].Symbol != "" ||
			in[0].TargetSegment-1 != m.f.Segment || in[0].Relative {
			break
		}
		raw, err := m.img.ReadAt(target, 4)
		if err != nil {
			return nil, bad
		}
		place := int(binary.LittleEndian.Uint32(m.f.Bytes[at:])+in[0].Displacement) - int(m.f.Offset)
		entries = append(entries, pair{place, binary.LittleEndian.Uint32(raw)})
		m.cover(at, 4)
		m.pieces[target] = 4
		at, target = at+4, target+4
	}
	if len(entries) == 0 {
		return nil, bad
	}
	if m.index != nil {
		n := 0
		for m.index.at+n < len(m.f.Bytes) && int(m.f.Bytes[m.index.at+n]) < len(entries) && !m.f.Mask[m.index.at+n] {
			n++
		}
		raw, err := m.img.ReadAt(m.index.target, n)
		if n == 0 || err != nil || !bytes.Equal(raw, m.f.Bytes[m.index.at:m.index.at+n]) {
			return nil, fmt.Sprintf("the table of bytes used at 0x%08x differs", site)
		}
		m.cover(m.index.at, n)
		m.pieces[m.index.target] = n
		m.index = nil
	}
	return entries, ""
}

// pads are the instructions without effect that Visual C++ fills a gap of two to seven bytes with (npad in its
// listing.inc).
var pads = [][]byte{
	{0x8b, 0xff}, {0x8d, 0x49, 0x00}, {0x8d, 0x64, 0x24, 0x00}, {0x05, 0, 0, 0, 0},
	{0x8d, 0x9b, 0, 0, 0, 0}, {0x8d, 0xa4, 0x24, 0, 0, 0, 0},
}

// filling is the length of the filling that code starts with, or 0.
func filling(code []byte) int {
	for _, p := range pads {
		if bytes.HasPrefix(code, p) {
			return len(p)
		}
	}
	return 0
}

// leftOver returns the first byte of the object's function that the walk did not reach and that is neither padding nor a
// jump the walk had no use for, or -1.
func (m *moved) leftOver() int {
	for i := 0; i < len(m.covered); {
		if m.covered[i] || m.f.Bytes[i] == 0x90 || m.f.Bytes[i] == 0xcc {
			i++
			continue
		}
		if n := filling(m.f.Bytes[i:]); n > 0 && i+n < len(m.covered) && (i+n)%4 == 0 && len(m.fixupsIn(i+n, 4)) == 1 && m.covered[i+n] && len(m.fixupsIn(i, n)) == 0 {
			i += n // in front of a jump table, and nothing runs into it: the walk would have come this way
			continue
		}
		x, err := x86asm.Decode(m.f.Bytes[i:], 32)
		if err != nil || x.Op != x86asm.JMP || len(m.fixupsIn(i, x.Len)) > 0 {
			return i
		}
		if _, ok := x.Args[0].(x86asm.Rel); !ok {
			return i
		}
		i += x.Len
	}
	return -1
}

// extent counts the bytes of the target that were compared and the separate runs they form. Jumps the walk followed are not
// compared, so they are not counted and they do not join two runs.
func (m *moved) extent() (n, runs int) {
	at := make([]uint32, 0, len(m.pieces))
	for a := range m.pieces {
		at = append(at, a)
	}
	sort.Slice(at, func(i, j int) bool { return at[i] < at[j] })
	var end uint32
	for _, a := range at {
		if runs == 0 || a != end {
			runs++
		}
		n += m.pieces[a]
		end = a + uint32(m.pieces[a]) //nolint:gosec // G115: a length inside the function
	}
	return n, runs
}
