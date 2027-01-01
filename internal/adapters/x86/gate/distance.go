package gate

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Distance says how far a candidate function is from the target, as a tuple of small integers, lower is closer and all
// zero is an exact match. It is ranked in field order: a candidate with a smaller Order always beats one with a larger
// Order, whatever the later fields say. The fields hold counts only: nothing from the target's bytes is spelled out, so a
// line that prints a Distance cannot leak the code it is compared with.
type Distance struct {
	// Order is the edit distance between the two instruction sequences once registers, frame locals, addresses and branch
	// targets are masked: an inserted, missing or different instruction. A substitution counts twice.
	Order int
	// Size is the difference in length in bytes.
	Size int
	// Slots counts differences in the multiset of (instruction, frame offset) pairs on [ebp+N], [ebp-N] and [esp+N] operands: a
	// local or a parameter in the wrong place, which the masked sequence cannot see.
	Slots int
	// RegsLocal counts aligned instructions that differ only in which register was chosen, where a callee-saved register
	// (ebx, esi, edi) is involved: the compiler gave a different local a register.
	RegsLocal int
	// RegsEval counts aligned instructions that differ only in eax, ecx or edx: the order the compiler evaluated an
	// expression in.
	RegsEval int
	// Bytes counts positions whose byte differs and is not covered by a fixup: the coarsest measure, kept to break ties.
	Bytes int

	// The fields below take no part in Packed and are not on the DISTANCE line. Inserted and Deleted are the two halves
	// of Order: instructions only the candidate has and only the target has. Moved counts the pairs among them that are
	// the same masked instruction, missing in one place and extra in another.
	Inserted, Deleted, Moved int
	// AlignedBytes is Bytes counted inside aligned instructions and after the last decoded one only, so that one inserted
	// instruction does not count every byte after it. It is what Lanes shows; ranking keeps Bytes.
	AlignedBytes int
	// What the verdict refuses and the six ranked fields do not see: a reference to something else, a data table, a
	// function the compiler wrote, masked bytes over the limit, no ret at the end, and functions of one source that put a
	// zero-filled segment at different addresses.
	References, Data, Body, Masked, NoRet, Bases int
}

// Lane is one kind of wrong of a Distance, and what one of them weighs.
type Lane struct {
	Name          string
	Count, Points int
}

// LaneNames are the names of Lanes, in their order.
var LaneNames = []string{"order", "size", "slots", "regs_local", "regs_eval", "bytes", "references", "data", "body",
	"masked", "no_ret", "bases"}

// lanePoints are the points per wrong of each of LaneNames. They are for display: nothing is ranked by their sum.
var lanePoints = []int{100, 20, 10, 5, 3, 1, 1, 1, 1, 1, 1, 1}

// Lanes are the counts a page shows, the six ranked ones first; bytes is AlignedBytes.
func (d Distance) Lanes() []Lane {
	counts := []int{d.Order, d.Size, d.Slots, d.RegsLocal, d.RegsEval, d.AlignedBytes, d.References, d.Data, d.Body,
		d.Masked, d.NoRet, d.Bases}
	out := make([]Lane, len(counts))
	for i, n := range counts {
		out[i] = Lane{LaneNames[i], n, lanePoints[i]}
	}
	return out
}

// Total is the sum of the lanes' points.
func (d Distance) Total() (total int) {
	for _, l := range d.Lanes() {
		total += l.Count * l.Points
	}
	return total
}

// Refused counts what the verdict refuses and the six ranked fields do not see. It ranks below them.
func (d Distance) Refused() int { return d.References + d.Data + d.Body + d.Masked + d.NoRet + d.Bases }

// floor gives a DIFFERENT function that no lane counts one differing byte, so that it never shows a total of 0.
func (d *Distance) floor() {
	if d.Total() == 0 {
		d.AlignedBytes = max(d.Bytes, 1)
	}
}

// maxComponent caps a component when the tuple is packed into one score.
const maxComponent = 1023

// Packed folds the tuple into one non-negative integer that sorts the same way as the tuple, each field capped at 1023.
// A zero distance packs to 0, the score of a match.
func (d Distance) Packed() int {
	c := func(v int) int {
		if v > maxComponent {
			return maxComponent
		}
		if v < 0 {
			return 0
		}
		return v
	}
	return c(d.Order)<<50 | c(d.Size)<<40 | c(d.Slots)<<30 | c(d.RegsLocal)<<20 | c(d.RegsEval)<<10 | c(d.Bytes)
}

// Nearer reports whether d is strictly nearer the target than o: the first field, in the order of the tuple, that
// differs decides. The fields are compared as they are and not as Packed caps them, so two distances that Packed folds
// together are still told apart.
func (d Distance) Nearer(o Distance) bool {
	a := [...]int{d.Order, d.Size, d.Slots, d.RegsLocal, d.RegsEval, d.Bytes}
	b := [...]int{o.Order, o.Size, o.Slots, o.RegsLocal, o.RegsEval, o.Bytes}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// String is the part of the DISTANCE line after the keyword.
func (d Distance) String() string {
	return fmt.Sprintf("order=%d size=%d slots=%d regs_local=%d regs_eval=%d bytes=%d",
		d.Order, d.Size, d.Slots, d.RegsLocal, d.RegsEval, d.Bytes)
}

// distanceKeys are the fields of a DISTANCE line, in order.
var distanceKeys = []string{"order", "size", "slots", "regs_local", "regs_eval", "bytes"}

// ParseDistance reads a line the gate printed: "DISTANCE order=N size=N slots=N regs_local=N regs_eval=N bytes=N". It
// accepts exactly those six fields in that order with plain non-negative numbers, and nothing else.
func ParseDistance(line string) (Distance, bool) {
	fields := strings.Fields(line)
	if len(fields) != len(distanceKeys)+1 || fields[0] != "DISTANCE" {
		return Distance{}, false
	}
	vals := make([]int, len(distanceKeys))
	for i, key := range distanceKeys {
		name, num, found := strings.Cut(fields[i+1], "=")
		if !found || name != key {
			return Distance{}, false
		}
		v, err := strconv.Atoi(num)
		if err != nil || v < 0 || v > 1<<24 {
			return Distance{}, false
		}
		vals[i] = v
	}
	return Distance{Order: vals[0], Size: vals[1], Slots: vals[2], RegsLocal: vals[3], RegsEval: vals[4], Bytes: vals[5]}, true
}

type slotKey struct {
	op   string
	disp int64
}

// decoded is one instruction with its masked token, the registers it names in operand order, and its frame slot.
type decoded struct {
	token string
	regs  []string
	slot  *slotKey
	// pos and n are where the instruction stands in its function and how long it is.
	pos, n int
}

// decode reads 32-bit instructions until the bytes end or stop decoding. covered says whether a byte is covered by a
// fixup. It never panics on bad bytes: it stops and reports how far it got.
func decode(code []byte, covered []bool, inImage func(uint32) bool, mode int) (out []decoded) {
	pos := 0
	for pos < len(code) {
		if mode == 32 {
			if tokens, n := switchTables(code, covered, pos, inImage); n > 0 {
				out = append(out, tokens...)
				pos += n
				continue
			}
		}
		inst, err := x86asm.Decode(code[pos:], mode)
		if err != nil || inst.Len < 1 {
			break
		}
		d := describe(inst, fixupField(code, covered, pos, inst.Len, hasImmediate(inst)), inImage, mode)
		d.pos, d.n = pos, inst.Len
		out = append(out, d)
		pos += inst.Len
	}
	return out
}

// minTableEntries is the fewest addresses in a row that are read as a jump table. Fewer could be an instruction.
const minTableEntries = 3

// switchTables reads the tables a compiler lays behind a function's code for its switches, so that they are not decoded
// as instructions: a jump table of four-byte addresses at pos, then, when nothing but padding follows it, the byte table
// that picks its entries. Each address is one token, masked like any other, and each byte of the second table is one token
// holding its value. n is the number of bytes read, 0 when there is no table at pos.
func switchTables(code []byte, covered []bool, pos int, inImage func(uint32) bool) (out []decoded, n int) {
	entries := 0
	for p := pos; p+4 <= len(code) && isTableEntry(code, covered, p, inImage); p += 4 {
		entries++
	}
	if entries < minTableEntries {
		return nil, 0
	}
	for i := 0; i < entries; i++ {
		out = append(out, decoded{token: "dd SYM", pos: pos + 4*i, n: 4})
	}
	n = 4 * entries
	end := len(code)
	for end > pos+n && (code[end-1] == 0x90 || code[end-1] == 0xcc) {
		end--
	}
	for _, b := range code[pos+n : end] {
		if int(b) >= entries {
			return out, n
		}
	}
	for i, b := range code[pos+n : end] {
		out = append(out, decoded{token: "db " + strconv.Itoa(int(b)), pos: pos + n + i, n: 1})
	}
	return out, len(code) - pos
}

// isTableEntry says whether the four bytes at p are an address: all covered by a fixup, or, with no fixups to go by,
// pointing into the image.
func isTableEntry(code []byte, covered []bool, p int, inImage func(uint32) bool) bool {
	if covered == nil {
		return inImage != nil && inImage(binary.LittleEndian.Uint32(code[p:]))
	}
	return p+4 <= len(covered) && covered[p] && covered[p+1] && covered[p+2] && covered[p+3]
}

// fixupSpan says which operand fields of one instruction a fixup covers.
type fixupSpan struct {
	// immediate is true when a fixup run reaches the last byte of the instruction, where an immediate sits.
	immediate bool
	// displacement is true when a fixup run ends earlier, or the instruction has no immediate: it is the address in a
	// memory operand.
	displacement bool
}

// fixupField finds where the fixups fall inside one instruction. An immediate is always the last field of an instruction, so
// a covered run that ends on its last byte belongs to an immediate when the instruction has one; any other covered run is
// the displacement of a memory operand. Position, not value, decides, because the placeholder the compiler leaves is 0 and
// an immediate of 0 would otherwise be masked too.
func fixupField(code []byte, covered []bool, pos, n int, hasImmediate bool) fixupSpan {
	var span fixupSpan
	end := pos + n
	for i := pos; i < end && i < len(covered); i++ {
		if !covered[i] {
			continue
		}
		j := i
		for j+1 < end && j+1 < len(covered) && covered[j+1] {
			j++
		}
		if j == end-1 && hasImmediate {
			span.immediate = true
		} else {
			span.displacement = true
		}
		i = j
	}
	return span
}

// hasImmediate says whether an instruction has an immediate operand.
func hasImmediate(inst x86asm.Inst) bool {
	for _, a := range inst.Args {
		if _, ok := a.(x86asm.Imm); ok {
			return true
		}
	}
	return false
}

// describe builds the masked token for one instruction. span says which operand a fixup covers: that operand, and any
// operand that is an address of the module, is masked; no other is.
func describe(inst x86asm.Inst, span fixupSpan, inImage func(uint32) bool, mode int) decoded {
	d := decoded{}
	var b strings.Builder
	b.WriteString(strings.ToLower(inst.Op.String()))
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		b.WriteByte(' ')
		if _, imm := a.(x86asm.Imm); imm && inst.Op == x86asm.SUB && inst.Args[0] == x86asm.ESP {
			b.WriteString("FRAME") // the size of the frame, which the size and byte counts still see
			continue
		}
		switch v := a.(type) {
		case x86asm.Reg:
			name := strings.ToLower(v.String())
			d.regs = append(d.regs, name)
			b.WriteString("R" + regWidth(name))
		case x86asm.Mem:
			b.WriteString(memToken(v, int(inst.MemBytes), span, inImage, mode, &d))
		case x86asm.Imm:
			if span.immediate || isImageAddress(int64(v), inImage) {
				b.WriteString("SYM")
			} else {
				b.WriteString(strconv.FormatInt(int64(v), 10))
			}
		case x86asm.Rel:
			b.WriteString("REL")
		default:
			b.WriteString("?")
		}
	}
	d.token = b.String()
	return d
}

// isImageAddress says whether a value is an address inside the target image, by the image's own section table. With no image
// known nothing is taken for an address.
func isImageAddress(v int64, inImage func(uint32) bool) bool {
	return inImage != nil && v >= 0 && v <= 0xffffffff && inImage(uint32(v))
}

// memToken masks a memory operand. A frame local ([ebp-N]) is masked, and counted as a slot instead; a parameter
// ([ebp+N]) keeps its offset; an address of the module, or one a fixup covers, becomes SYM.
func memToken(m x86asm.Mem, width int, span fixupSpan, inImage func(uint32) bool, mode int, d *decoded) string {
	for _, r := range []x86asm.Reg{m.Base, m.Index} {
		if r != 0 {
			d.regs = append(d.regs, strings.ToLower(r.String()))
		}
	}
	w := strconv.Itoa(width)
	if (m.Base == x86asm.EBP || m.Base == x86asm.BP) && m.Index == 0 {
		d.slot = &slotKey{op: "", disp: m.Disp}
		if m.Disp < 0 {
			return "[L]" + w
		}
		return "[P" + strconv.FormatInt(m.Disp, 10) + "]" + w
	}
	// Without a frame pointer locals and parameters are both reached from esp, and one local or push more moves every
	// offset. The offset is counted as a slot, as a frame local's is, and left out of the instruction.
	if m.Base == x86asm.ESP && !span.displacement {
		d.slot = &slotKey{op: "esp ", disp: m.Disp}
		index := ""
		if m.Index != 0 {
			index = "I" + strconv.Itoa(int(m.Scale))
		}
		return "[S" + index + "]" + w
	}
	var b strings.Builder
	if mode == 16 && m.Segment != 0 {
		b.WriteString(strings.ToLower(m.Segment.String()) + ":")
	}
	b.WriteString("[")
	if m.Base != 0 {
		b.WriteString("B")
	}
	if m.Index != 0 {
		b.WriteString("I" + strconv.Itoa(int(m.Scale)))
	}
	switch {
	case span.displacement || isImageAddress(m.Disp, inImage) || mode == 16 && isAddress16(m):
		b.WriteString("SYM")
	case m.Disp != 0:
		b.WriteString(strconv.FormatInt(m.Disp, 10))
	}
	b.WriteString("]" + w)
	return b.String()
}

// regWidth names the width of a register by its name: "8", "16", "32" or the name itself for anything else.
func regWidth(name string) string {
	switch {
	case strings.HasPrefix(name, "st"):
		return "ST"
	case len(name) == 3 && name[0] == 'e':
		return "32"
	case len(name) == 2 && (name[1] == 'l' || name[1] == 'h'):
		return "8"
	case len(name) == 2:
		return "16"
	}
	return name
}

// calleeSaved says whether a register belongs to the set the compiler hands to locals.
func calleeSaved(name string) bool {
	switch name {
	case "bl", "bh", "bx", "ebx", "si", "esi", "di", "edi":
		return true
	}
	return false
}

// maxAlignCells bounds the table used to align the two sequences. Beyond it only the order distance is computed.
const maxAlignCells = 16 << 20

// Measure returns the distance of a candidate function from the target. candCovered marks the candidate bytes a fixup
// covers (nil for none); those positions are ignored in the byte count and their operands are masked. It decodes both
// sides as 32-bit code and stops at the first byte it cannot decode, so jump tables and constants after the code cost
// only byte differences.
func Measure(cand []byte, candCovered []bool, target []byte, inImage func(uint32) bool) Distance {
	return measureWith(cand, candCovered, target, nil, inImage, 32, nil)
}

// Measure16 is Measure for 16-bit code. A 16-bit program has no table of addresses in the image, so an operand that is an
// address by its form (a direct operand, or a displacement too large for one byte) is masked on both sides. targetCovered
// marks the target bytes the program's loader relocates.
func Measure16(cand []byte, candCovered []bool, target []byte, targetCovered []bool) Distance {
	return measureWith(cand, candCovered, target, targetCovered, nil, 16, nil)
}

// isAddress16 reports whether a 16-bit memory operand's displacement is an address rather than a small member offset.
func isAddress16(m x86asm.Mem) bool {
	return m.Base == 0 && m.Index == 0 || m.Disp < -128 || m.Disp > 127
}

// referenceCheck counts the wrong references of the candidate instruction at candPos, n bytes long, where the aligned
// instruction of the target stands at targetPos.
type referenceCheck func(candPos, targetPos, n int) int

func measureWith(cand []byte, candCovered []bool, target []byte, targetCovered []bool, inImage func(uint32) bool,
	mode int, wrong referenceCheck) Distance {
	cs := decode(cand, candCovered, inImage, mode)
	ts := decode(target, targetCovered, inImage, mode)
	d := Distance{Size: abs(len(cand) - len(target)), Slots: slotDifference(cs, ts)}
	// differing counts the uncovered bytes that differ in n bytes from i of the candidate and j of the target.
	differing := func(i, j, n int) (count int) {
		for k := 0; k < n && i+k < len(cand) && j+k < len(target); k++ {
			if (i+k >= len(candCovered) || !candCovered[i+k]) && cand[i+k] != target[j+k] {
				count++
			}
		}
		return count
	}
	d.Bytes = differing(0, 0, len(cand))
	matchedC, matchedT := make([]bool, len(cs)), make([]bool, len(ts))
	aligned := false
	d.Order, d.RegsLocal, d.RegsEval = alignedDifferences(cs, ts, func(i, j int) {
		aligned, matchedC[i], matchedT[j] = true, true, true
		d.AlignedBytes += differing(cs[i].pos, ts[j].pos, min(cs[i].n, ts[j].n))
		if wrong != nil {
			d.References += wrong(cs[i].pos, ts[j].pos, cs[i].n)
		}
	})
	common := (len(cs) + len(ts) - d.Order) / 2
	d.Inserted, d.Deleted = len(cs)-common, len(ts)-common
	if !aligned {
		// Nothing was paired: the sequences are too long to align, or share nothing.
		d.AlignedBytes = d.Bytes
		return d
	}
	missing := map[string]int{}
	for j, t := range ts {
		if !matchedT[j] {
			missing[t.token]++
		}
	}
	for i, c := range cs {
		if !matchedC[i] && missing[c.token] > 0 {
			missing[c.token]--
			d.Moved++
		}
	}
	// What neither side decodes, a jump table or a constant after the code, is compared where it stands after the last
	// instruction.
	end := func(list []decoded) int { return list[len(list)-1].pos + list[len(list)-1].n }
	d.AlignedBytes += differing(end(cs), end(ts), len(cand))
	return d
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// slotDifference is the size of the symmetric difference of the two multisets of (instruction, frame offset).
func slotDifference(a, b []decoded) int {
	count := func(list []decoded) map[slotKey]int {
		m := map[slotKey]int{}
		for _, x := range list {
			if x.slot == nil {
				continue
			}
			m[slotKey{op: x.slot.op + strings.SplitN(x.token, " ", 2)[0], disp: x.slot.disp}]++
		}
		return m
	}
	ca, cb := count(a), count(b)
	diff := 0
	for k, n := range ca {
		diff += abs(n - cb[k])
	}
	for k, n := range cb {
		if _, seen := ca[k]; !seen {
			diff += n
		}
	}
	return diff
}

// alignedDifferences aligns the two token sequences on their longest common subsequence. It returns the edit distance
// (insertions plus deletions), and, over the aligned pairs, how many differ only in registers, split by whether a
// callee-saved register is involved. When the sequences are too long to align the register counts are 0.
func alignedDifferences(a, b []decoded, pair func(i, j int)) (order, regsLocal, regsEval int) {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		return n + m, 0, 0
	}
	if n >= 1<<16 || m >= 1<<16 || n*m > maxAlignCells {
		return n + m - 2*lcsLength(a, b), 0, 0
	}
	// table[i][j] is the LCS length of a[i:] and b[j:].
	table := make([][]uint16, n+1)
	for i := range table {
		table[i] = make([]uint16, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case a[i].token == b[j].token:
				table[i][j] = table[i+1][j+1] + 1
			case table[i+1][j] >= table[i][j+1]:
				table[i][j] = table[i+1][j]
			default:
				table[i][j] = table[i][j+1]
			}
		}
	}
	order = n + m - 2*int(table[0][0])
	for i, j := 0, 0; i < n && j < m; {
		switch {
		case a[i].token == b[j].token:
			pair(i, j)
			local, eval := registerRow(a[i].regs, b[j].regs)
			regsLocal += local
			regsEval += eval
			i++
			j++
		case table[i+1][j] >= table[i][j+1]:
			i++
		default:
			j++
		}
	}
	return order, regsLocal, regsEval
}

// registerRow classifies one aligned pair: (1, 0) when a callee-saved register is among the differing ones, (0, 1) when
// only evaluation registers differ, (0, 0) when the registers are the same.
func registerRow(a, b []string) (local, eval int) {
	if len(a) != len(b) {
		return 0, 0
	}
	differs, involvesLocal := false, false
	for i := range a {
		if a[i] == b[i] {
			continue
		}
		differs = true
		if calleeSaved(a[i]) || calleeSaved(b[i]) {
			involvesLocal = true
		}
	}
	switch {
	case !differs:
		return 0, 0
	case involvesLocal:
		return 1, 0
	}
	return 0, 1
}

// lcsLength is the longest common subsequence length using two rows of memory, for sequences too long to align.
func lcsLength(a, b []decoded) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			switch {
			case a[i].token == b[j].token:
				cur[j] = prev[j+1] + 1
			case prev[j] >= cur[j+1]:
				cur[j] = prev[j]
			default:
				cur[j] = cur[j+1]
			}
		}
		prev, cur = cur, prev
		for k := range cur {
			cur[k] = 0
		}
	}
	return prev[0]
}
