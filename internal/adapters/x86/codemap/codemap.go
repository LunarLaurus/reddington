// Package codemap maps the code section of a 32-bit x86 PE program: where every function starts and ends, what kind it is,
// what it calls and imports, and what the bytes between functions are. It is the count a decompilation measures its
// progress against, so every byte of the code section is accounted for exactly once.
//
// Functions come in two tiers. Trusted functions start at an address of the start list (Ghidra's), of the run-time
// library table, at the target of a direct call from a trusted function or, in a Microsoft program, at a catch block of
// an exception table or a static initialiser of a start-up table; they alone are counted. Candidates are found
// by evidence that can be wrong: a value in a data section or an immediate operand that points into the code (pointer),
// or code that looks like a function in the space between functions (gap). A candidate never starts inside a trusted
// function and never shortens one; candidates are listed apart so that something stronger can confirm them.
//
// A function's extent is followed from its entry, as a disassembler does: through every branch, with the jump table of a
// switch and the constants its own instructions read from just after it, and never past the next function.
package codemap

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/pe"
)

// Kinds of a function.
const (
	KindProgram     = "program"
	KindImportThunk = "import thunk"
	KindRTL         = "rtl"
	// KindCatch is a catch block that stands behind its function: no source matches it alone, and it is matched when
	// the function before it is matched with a behind= that reaches over it.
	KindCatch = "catch block"
)

// Columns are the columns of tables/functions.csv and tables/candidates.csv, in order.
var Columns = []string{"address", "end", "size", "kind", "name", "name_from", "detail", "called_by", "calls", "imports",
	"in_ghidra_list", "found_by"}

// Family holds what one compiler family's tools do differently in the code section.
type Family struct {
	// Fill are the bytes the tools put between functions: int 3 and nop for Microsoft's, and zeros too for Borland's.
	Fill []byte
	// DeadTails: code that directly follows a function, with no fill between, that only the gap search found and that
	// pops ebp without pushing it, is that function's unreached tail. Borland's compiler leaves such code; in a Microsoft program, where functions sit
	// back to back, it may be a function nothing calls, so it stays a candidate.
	DeadTails bool
	// Tables: the compiler writes Microsoft's exception and start-up tables, which name functions that no call reaches.
	Tables bool
}

// Families are the code map rules of every compiler family the gate can run. A profile's Family names its entry.
var Families = map[string]Family{
	"msvc": {Fill: []byte{0xCC, 0x90}, Tables: true},
	// Microsoft's early 32-bit C compilers pad with nop.
	"msc386":  {Fill: []byte{0xCC, 0x90}},
	"masm386": {Fill: []byte{0xCC, 0x90}},
	"borland": {Fill: []byte{0x00, 0xCC, 0x90}, DeadTails: true},
}

// maxRounds bounds each search for new starts; a round only adds starts, so real code ends long before this.
const maxRounds = 64

// Function is one row of the map.
type Function struct {
	Start, End uint32
	// Kind is KindProgram, KindImportThunk or KindRTL.
	Kind string
	// Name is the library or import name, or fn_<address>; NameFrom says which.
	Name, NameFrom string
	// Detail describes a thunk: an import thunk, a function that is only a jump, or a this-adjusting thunk the compiler
	// writes ("made by the compiler: ..."). Empty for an ordinary function.
	Detail string
	// Calls are the direct call targets in order of first use; Imports the import table entries it calls or jumps through.
	Calls   []uint32
	Imports []string
	// CalledBy counts the trusted functions that call this one directly.
	CalledBy int
	// InGhidra says whether the start was in the list. FoundBy says how the start was found: "ghidra", "rtl", "call",
	// "catch", "initialiser", "pointer" or "gap".
	InGhidra bool
	FoundBy  string
	// pointers are the immediate operands of its instructions that point into the code section.
	pointers []uint32
	// tearsDown: it pops ebp (or leaves) without having pushed it, which only the tail of another function does.
	tearsDown bool
}

// Size is the function's length in bytes.
func (f Function) Size() uint32 { return f.End - f.Start }

// Bytes accounts for every byte of the code section.
type Bytes struct {
	// InFunctions and InCandidates are the bytes inside a trusted function or a candidate.
	InFunctions, InCandidates uint32
	// Fill are the family's fill bytes between functions; Other the rest: data, or code nothing reaches.
	Fill, Other uint32
}

// Map is the map of one program's code section.
type Map struct {
	CodeStart, CodeEnd uint32
	// Functions are the trusted functions; Candidates the ones only weaker evidence found.
	Functions, Candidates []Function
	Code                  Bytes
	// Ignored are listed starts outside the code section.
	Ignored []uint32
}

// Options are the inputs besides the program.
type Options struct {
	// Family are the rules of the program's compiler family (Families). Required.
	Family Family
	// Ghidra are the function starts of a Ghidra analysis.
	Ghidra []uint32
	// RTL names the functions known to be the compiler's run-time library, by address.
	RTL map[uint32]string
}

type mapper struct {
	code     []byte
	lo, hi   uint32
	imports  map[uint32]string
	fill     [256]bool
	inGhidra map[uint32]bool
	// dataPointers are the values in the data sections that point into the code section.
	dataPointers []uint32
	// catches and initialised are the starts that an exception table and a start-up table name.
	catches, initialised map[uint32]bool
}

// Build maps the code section of img.
func Build(img *pe.Image, opt Options) (*Map, error) {
	if len(opt.Family.Fill) == 0 {
		return nil, fmt.Errorf("codemap: no compiler family rules: name the target's compiler")
	}
	lo, hi := img.CodeRange()
	if lo == 0 && hi == 0 {
		return nil, fmt.Errorf("codemap: the program has no code section")
	}
	sec, _ := img.CodeSection()
	readable := min(sec.RawSize, sec.VirtualSize)
	if sec.VirtualSize == 0 {
		readable = sec.RawSize
	}
	code, err := img.ReadAt(lo, int(min(readable, hi-lo)))
	if err != nil {
		return nil, fmt.Errorf("codemap: read the code section: %w", err)
	}
	code = append(code, make([]byte, int(hi-lo)-len(code))...) // the zero-filled tail up to the section alignment
	imports, err := img.Imports()
	if err != nil {
		return nil, fmt.Errorf("codemap: %w", err)
	}
	mp := &mapper{code: code, lo: lo, hi: hi, imports: imports, inGhidra: map[uint32]bool{},
		catches: map[uint32]bool{}, initialised: map[uint32]bool{},
		dataPointers: dataPointers(img, lo, hi)}
	for _, b := range opt.Family.Fill {
		mp.fill[b] = true
	}
	m := &Map{CodeStart: lo, CodeEnd: hi}

	trusted := map[uint32]string{}
	for _, a := range opt.Ghidra {
		if a < lo || a >= hi {
			m.Ignored = append(m.Ignored, a)
			continue
		}
		trusted[a], mp.inGhidra[a] = "ghidra", true
	}
	for a := range opt.RTL {
		if a >= lo && a < hi && trusted[a] == "" {
			trusted[a] = "rtl"
		}
	}
	sort.Slice(m.Ignored, func(i, j int) bool { return m.Ignored[i] < m.Ignored[j] })

	// The trusted tier: the list, then every direct call from it, until nothing new is called; then what the tables of a
	// Microsoft program name, and what that calls.
	var catches []uint32
	if opt.Family.Tables {
		catches = catchBlocks(img, lo, hi)
		for _, a := range catches {
			mp.catches[a] = true
		}
	}
	var funcs []Function
	for round := 0; round < maxRounds; round++ {
		funcs = mp.extents(trusted, nil)
		added := false
		for _, f := range funcs {
			for _, t := range f.Calls {
				if t >= lo && t < hi && trusted[t] == "" {
					trusted[t], added = "call", true
				}
			}
		}
		if !added && opt.Family.Tables {
			added = mp.fromTables(img, trusted, funcs, catches)
		}
		if !added {
			break
		}
	}

	// The candidate tier, in the space the trusted functions leave.
	candidates := map[uint32]string{}
	var cands []Function
	for round := 0; round < maxRounds; round++ {
		cands = mp.extents(candidates, funcs)
		occupied := merge(funcs, cands)
		added := false
		for _, f := range cands {
			for _, t := range f.Calls {
				if mp.free(t, occupied, trusted, candidates) && mp.plausibleIn(t, occupied) {
					candidates[t], added = "call", true
				}
			}
		}
		if !added {
			for _, p := range mp.pointerStarts(occupied, trusted, candidates) {
				candidates[p], added = "pointer", true
			}
		}
		if !added {
			for _, a := range mp.gapStarts(occupied) {
				candidates[a], added = "gap", true
			}
		}
		if !added {
			break
		}
	}

	if opt.Family.DeadTails {
		funcs, cands = deadTails(funcs, cands)
	}

	called := map[uint32]int{}
	for _, f := range funcs {
		for _, t := range f.Calls {
			called[t]++
		}
	}
	for _, list := range [][]Function{funcs, cands} {
		for i := range list {
			list[i].CalledBy = called[list[i].Start]
			mp.classify(&list[i], opt.RTL)
		}
	}
	// An import thunk is unambiguous by its shape, however it was found: it joins the trusted functions.
	kept := cands[:0:0]
	for _, c := range cands {
		if c.Kind == KindImportThunk {
			funcs = append(funcs, c)
		} else {
			kept = append(kept, c)
		}
	}
	cands = kept
	sort.Slice(funcs, func(i, j int) bool { return funcs[i].Start < funcs[j].Start })
	m.Functions, m.Candidates = funcs, cands
	for _, f := range funcs {
		m.Code.InFunctions += f.Size()
	}
	for _, f := range cands {
		m.Code.InCandidates += f.Size()
	}
	for _, g := range gaps(merge(funcs, cands), lo, hi) {
		for a := g[0]; a < g[1]; a++ {
			if mp.fill[code[a-lo]] {
				m.Code.Fill++
			} else {
				m.Code.Other++
			}
		}
	}
	return m, nil
}

// fromTables adds to the trusted starts what the exception and start-up tables name, and reports whether it added any.
// A catch block inside a function's extent stays part of that function, which goes on after it.
func (mp *mapper) fromTables(img *pe.Image, trusted map[uint32]string, funcs []Function, catches []uint32) bool {
	added := false
	for _, a := range catches {
		if trusted[a] == "" && !inside(a, funcs) {
			trusted[a], added = "catch", true
		}
	}
	for _, a := range mp.initialisers(img, funcs) {
		for _, t := range append([]uint32{a}, mp.stubTargets(a)...) {
			mp.initialised[t] = true
			if trusted[t] == "" {
				trusted[t], added = "initialiser", true
			}
		}
	}
	return added
}

// extents computes the functions of one tier. Each ends before the next start of its own tier and, when fixed is given,
// before the next function of that tier; a start inside a fixed function is dropped.
func (mp *mapper) extents(tier map[uint32]string, fixed []Function) []Function {
	starts := make([]uint32, 0, len(tier))
	for a := range tier {
		if !inside(a, fixed) {
			starts = append(starts, a)
		}
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	out := make([]Function, 0, len(starts))
	for i, a := range starts {
		limit := mp.hi
		if i+1 < len(starts) {
			limit = starts[i+1]
		}
		if k := sort.Search(len(fixed), func(j int) bool { return fixed[j].Start > a }); k < len(fixed) {
			limit = min(limit, fixed[k].Start)
		}
		end, insns := mp.extent(a, limit)
		f := Function{Start: a, End: end, InGhidra: mp.inGhidra[a], FoundBy: tier[a]}
		pushes, pops := false, false
		for _, in := range insns {
			switch {
			case in.inst.Op == x86asm.PUSH && in.inst.Args[0] == x86asm.EBP:
				pushes = true
			case in.inst.Op == x86asm.POP && in.inst.Args[0] == x86asm.EBP, in.inst.Op == x86asm.LEAVE:
				pops = true
			}
		}
		f.tearsDown = pops && !pushes
		for _, in := range insns {
			if t, ok := callTarget(in); ok && !contains(f.Calls, t) {
				f.Calls = append(f.Calls, t)
			}
			if name, ok := mp.importOf(in); ok && !containsString(f.Imports, name) {
				f.Imports = append(f.Imports, name)
			}
			f.pointers = append(f.pointers, mp.immediatePointers(in.inst)...)
		}
		out = append(out, f)
	}
	return out
}

// extent is the flow of the function at a, never past limit, with the constants its instructions read from just after
// the code: Borland's compiler places a function's floating-point constants there.
func (mp *mapper) extent(a, limit uint32) (uint32, []located) {
	end, insns := mp.follow(a, limit)
	for changed := true; changed; {
		changed = false
		for _, in := range insns {
			for _, arg := range in.inst.Args {
				mem, ok := arg.(x86asm.Mem)
				if !ok || mem.Base != 0 || mem.Index != 0 || mem.Segment != 0 || in.inst.MemBytes <= 0 {
					continue
				}
				d := uint32(mem.Disp)               //nolint:gosec // G115: a 32-bit displacement
				top := d + uint32(in.inst.MemBytes) //nolint:gosec // G115: an operand is at most 10 bytes
				if d >= end && top <= limit && top > end {
					end, changed = top, true
				}
			}
		}
	}
	return end, insns
}

// located is one decoded instruction and its address.
type located struct {
	pc   uint32
	inst x86asm.Inst
}

// follow walks the flow of the function at start, never at or past limit. It returns the end (one past the last byte
// reached, a jump table included) and the instructions in address order.
func (mp *mapper) follow(start, limit uint32) (uint32, []located) {
	seen := map[uint32]x86asm.Inst{}
	todo := []uint32{start}
	var tables []uint32
	end := start
	for len(todo) > 0 || len(tables) > 0 {
		if len(todo) == 0 {
			t := tables[len(tables)-1]
			tables = tables[:len(tables)-1]
			for ; t >= start && t+4 <= limit; t += 4 {
				target := le32(mp.code[t-mp.lo:])
				if target < start || target >= limit {
					break
				}
				end = max(end, t+4)
				todo = append(todo, target)
			}
			continue
		}
		pc := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for pc >= start && pc < limit {
			if _, done := seen[pc]; done {
				break
			}
			in, err := mp.decode(pc, limit)
			if err != nil {
				break
			}
			seen[pc] = in
			next := pc + uint32(in.Len) //nolint:gosec // G115: an instruction is at most 15 bytes
			end = max(end, next)
			if stops(in) {
				break
			}
			if t, ok := branchTarget(pc, in); ok {
				todo = append(todo, t)
			} else if table, ok := jumpTable(in); ok {
				tables = append(tables, table)
			}
			if in.Op == x86asm.JMP {
				break
			}
			pc = next
		}
	}
	addrs := make([]uint32, 0, len(seen))
	for a := range seen {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	out := make([]located, len(addrs))
	for i, a := range addrs {
		out[i] = located{a, seen[a]}
	}
	return end, out
}

func (mp *mapper) decode(pc, limit uint32) (x86asm.Inst, error) {
	stop := min(limit, pc+15)
	return x86asm.Decode(mp.code[pc-mp.lo:stop-mp.lo], 32)
}

// free says whether a is a new start in the code section outside every function so far.
func (mp *mapper) free(a uint32, occupied []Function, trusted, candidates map[uint32]string) bool {
	return a >= mp.lo && a < mp.hi && trusted[a] == "" && candidates[a] == "" && !inside(a, occupied)
}

// plausibleIn tests code at a against the space up to the next function.
func (mp *mapper) plausibleIn(a uint32, occupied []Function) bool {
	limit := mp.hi
	if k := sort.Search(len(occupied), func(j int) bool { return occupied[j].Start > a }); k < len(occupied) {
		limit = occupied[k].Start
	}
	_, ok := mp.plausible(a, limit)
	return ok
}

// boundary says whether a function can start at a: at the start of the code, after fill, after the end of a function,
// or after a return or an unconditional jump. A pointer into the middle of an instruction fails this.
func (mp *mapper) boundary(a uint32, occupied []Function) bool {
	if a == mp.lo {
		return true
	}
	prev := mp.code[a-1-mp.lo]
	if mp.fill[prev] || prev == 0xC3 {
		return true
	}
	if k := sort.Search(len(occupied), func(j int) bool { return occupied[j].Start >= a }) - 1; k >= 0 &&
		occupied[k].End == a {
		return true
	}
	at := func(back uint32) byte {
		if a-mp.lo < back {
			return 0
		}
		return mp.code[a-back-mp.lo]
	}
	return at(3) == 0xC2 || at(5) == 0xE9 || at(2) == 0xEB
}

// pointerStarts finds the candidates that pointers lead to: a pointer outside every function, on a boundary, followed by
// code that looks like a function.
func (mp *mapper) pointerStarts(occupied []Function, trusted, candidates map[uint32]string) []uint32 {
	list := append([]uint32(nil), mp.dataPointers...)
	for _, f := range occupied {
		list = append(list, f.pointers...)
	}
	sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
	var out []uint32
	for i, p := range list {
		if i > 0 && list[i-1] == p {
			continue
		}
		if mp.free(p, occupied, trusted, candidates) && mp.boundary(p, occupied) && mp.plausibleIn(p, occupied) {
			out = append(out, p)
		}
	}
	return out
}

// gapStarts finds candidates in the space between functions: after any fill, a start whose flow decodes cleanly, holds
// no instruction a program never runs, and ends in a return or a jump before the next function.
func (mp *mapper) gapStarts(occupied []Function) []uint32 {
	var out []uint32
	for _, g := range gaps(occupied, mp.lo, mp.hi) {
		a := g[0]
		for a < g[1] {
			for a < g[1] && mp.fill[mp.code[a-mp.lo]] {
				a++
			}
			if a >= g[1] {
				break
			}
			if end, ok := mp.plausible(a, g[1]); ok {
				out = append(out, a)
				a = end
				continue
			}
			for a < g[1] && !mp.fill[mp.code[a-mp.lo]] { // not code: skip to the next fill
				a++
			}
		}
	}
	return out
}

// plausible says whether code at a looks like a function; it returns the end of its flow.
func (mp *mapper) plausible(a, limit uint32) (uint32, bool) {
	if a+1 < limit && mp.code[a-mp.lo] == 0 && mp.code[a+1-mp.lo] == 0 {
		return 0, false // add [eax], al: zeros, not code
	}
	end, insns := mp.follow(a, limit)
	if len(insns) == 0 {
		return 0, false
	}
	terminated := false
	for _, in := range insns {
		if never(in.inst) {
			return 0, false
		}
		if stops(in.inst) || in.inst.Op == x86asm.JMP {
			terminated = true
		}
	}
	return end, terminated
}

// classify sets the kind, name and detail of a function.
func (mp *mapper) classify(f *Function, rtl map[uint32]string) {
	f.Kind, f.Name, f.NameFrom = KindProgram, fmt.Sprintf("fn_%08x", f.Start), "address"
	if name, ok := rtl[f.Start]; ok {
		f.Kind, f.Name, f.NameFrom = KindRTL, name, "library symbol"
	}
	if f.Kind == KindProgram && mp.catches[f.Start] {
		f.Kind, f.Detail = KindCatch, "the catch block of a try in the function before it"
		return
	}
	if f.Kind == KindProgram && mp.initialised[f.Start] {
		// progress reads a detail that starts with "static " as written by the compiler
		f.Detail = "static initialiser"
		return
	}
	_, insns := mp.follow(f.Start, f.End)
	if len(insns) == 1 && insns[0].inst.Op == x86asm.JMP {
		if name, ok := mp.importOf(insns[0]); ok && f.Size() == 6 {
			f.Kind, f.NameFrom = KindImportThunk, "import"
			f.Name = name[strings.Index(name, "!")+1:]
			f.Detail = "jumps through the import table to " + name
			return
		}
		if t, ok := branchTarget(insns[0].pc, insns[0].inst); ok {
			f.Detail = fmt.Sprintf("only a jump to 0x%08x", t)
		}
		return
	}
	if len(insns) == 2 && insns[1].inst.Op == x86asm.JMP {
		adj, ok := thisAdjustment(insns[0].inst)
		if t, isJump := branchTarget(insns[1].pc, insns[1].inst); ok && isJump {
			f.Detail = fmt.Sprintf("made by the compiler: adjusts this by %+d, then jumps to 0x%08x", adj, t)
		}
	}
}

// thisAdjustment recognises sub ecx, n and add ecx, n.
func thisAdjustment(in x86asm.Inst) (int64, bool) {
	if (in.Op != x86asm.SUB && in.Op != x86asm.ADD) || in.Args[0] != x86asm.ECX {
		return 0, false
	}
	imm, ok := in.Args[1].(x86asm.Imm)
	if !ok {
		return 0, false
	}
	if in.Op == x86asm.SUB {
		return -int64(imm), true
	}
	return int64(imm), true
}

func (mp *mapper) importOf(l located) (string, bool) {
	if l.inst.Op != x86asm.JMP && l.inst.Op != x86asm.CALL {
		return "", false
	}
	mem, ok := l.inst.Args[0].(x86asm.Mem)
	if !ok || mem.Base != 0 || mem.Index != 0 {
		return "", false
	}
	name, ok := mp.imports[uint32(mem.Disp)] //nolint:gosec // G115: a 32-bit displacement
	return name, ok
}

func callTarget(l located) (uint32, bool) {
	if l.inst.Op != x86asm.CALL {
		return 0, false
	}
	return branchTarget(l.pc, l.inst)
}

func branchTarget(pc uint32, in x86asm.Inst) (uint32, bool) {
	r, ok := in.Args[0].(x86asm.Rel)
	if !ok {
		return 0, false
	}
	return pc + uint32(in.Len) + uint32(r), true //nolint:gosec // G115: 32-bit address arithmetic wraps by design
}

// jumpTable recognises jmp [index*4 + table], a switch.
func jumpTable(in x86asm.Inst) (uint32, bool) {
	if in.Op != x86asm.JMP {
		return 0, false
	}
	mem, ok := in.Args[0].(x86asm.Mem)
	if !ok || mem.Base != 0 || mem.Index == 0 || mem.Scale != 4 {
		return 0, false
	}
	return uint32(mem.Disp), true //nolint:gosec // G115: a 32-bit displacement
}

// stops are the instructions after which the flow does not go on.
func stops(in x86asm.Inst) bool {
	switch in.Op {
	case x86asm.RET, x86asm.LRET, x86asm.IRET, x86asm.IRETD, x86asm.HLT, x86asm.INT:
		return true
	}
	return false
}

// never are the instructions a Windows program's own code does not hold; code that has them is data.
func never(in x86asm.Inst) bool {
	switch in.Op {
	case x86asm.IN, x86asm.OUT, x86asm.INSB, x86asm.INSW, x86asm.INSD, x86asm.OUTSB, x86asm.OUTSW, x86asm.OUTSD,
		x86asm.HLT, x86asm.CLI, x86asm.STI, x86asm.IRET, x86asm.IRETD, x86asm.ARPL, x86asm.BOUND, x86asm.INTO,
		x86asm.LES, x86asm.LDS, x86asm.LRET, x86asm.LCALL, x86asm.LJMP:
		return true
	case x86asm.INT:
		imm, ok := in.Args[0].(x86asm.Imm)
		return !ok || imm != 3
	}
	return false
}

// dataPointers lists the aligned 4-byte values of the initialised data sections that point into [lo, hi).
func dataPointers(img *pe.Image, lo, hi uint32) []uint32 {
	const code, initialised, execute = 0x20, 0x40, 0x20000000
	var out []uint32
	for _, s := range img.Sections {
		if s.Characteristics&initialised == 0 || s.Characteristics&(code|execute) != 0 {
			continue
		}
		size := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < size {
			size = s.VirtualSize
		}
		b, err := img.ReadAt(s.VA, int(size))
		if err != nil {
			continue
		}
		for i := 0; i+4 <= len(b); i += 4 {
			if v := le32(b[i:]); v >= lo && v < hi {
				out = append(out, v)
			}
		}
	}
	return out
}

// immediatePointers lists the immediate operands of an instruction that point into the code section: push offset f,
// mov reg, offset f.
func (mp *mapper) immediatePointers(in x86asm.Inst) []uint32 {
	if in.Op != x86asm.PUSH && in.Op != x86asm.MOV {
		return nil
	}
	var out []uint32
	for _, a := range in.Args {
		if imm, ok := a.(x86asm.Imm); ok {
			if v := uint32(imm); v >= mp.lo && v < mp.hi { //nolint:gosec // G115: a 32-bit immediate
				out = append(out, v)
			}
		}
	}
	return out
}

// deadTails gives each trusted function the gap candidates that follow it directly and tear down a stack frame they never
// set up, one after another, and drops them from the candidates.
func deadTails(funcs, cands []Function) ([]Function, []Function) {
	at := map[uint32]int{}
	for i, c := range cands {
		at[c.Start] = i
	}
	taken := map[int]bool{}
	for i := range funcs {
		for {
			k, ok := at[funcs[i].End]
			if !ok || taken[k] || cands[k].FoundBy != "gap" || !cands[k].tearsDown {
				break
			}
			taken[k] = true
			funcs[i].End = cands[k].End
			funcs[i].Calls = append(funcs[i].Calls, cands[k].Calls...)
			funcs[i].Imports = append(funcs[i].Imports, cands[k].Imports...)
		}
	}
	kept := cands[:0:0]
	for i, c := range cands {
		if !taken[i] {
			kept = append(kept, c)
		}
	}
	return funcs, kept
}

// merge returns both tiers in address order.
func merge(a, b []Function) []Function {
	out := append(append([]Function(nil), a...), b...)
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// inside says whether a lies within one of the functions (sorted by start), at or after its start.
func inside(a uint32, funcs []Function) bool {
	k := sort.Search(len(funcs), func(j int) bool { return funcs[j].Start > a }) - 1
	return k >= 0 && a < funcs[k].End
}

// gaps lists the address ranges between functions, and before the first and after the last.
func gaps(funcs []Function, lo, hi uint32) [][2]uint32 {
	var out [][2]uint32
	at := lo
	for _, f := range funcs {
		if f.Start > at {
			out = append(out, [2]uint32{at, f.Start})
		}
		at = max(at, f.End)
	}
	if hi > at {
		out = append(out, [2]uint32{at, hi})
	}
	return out
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func contains(list []uint32, v uint32) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// CSV renders tables/functions.csv, the trusted functions: a comment line, the column names, one row per function. The
// output depends only on the map, so a rebuild can be compared byte for byte.
func (m *Map) CSV(comment string) []byte { return render(comment, m.Functions) }

// CandidatesCSV renders tables/candidates.csv in the same form.
func (m *Map) CandidatesCSV(comment string) []byte { return render(comment, m.Candidates) }

func render(comment string, list []Function) []byte {
	var buf bytes.Buffer
	buf.WriteString("# " + comment + "\n")
	w := csv.NewWriter(&buf)
	_ = w.Write(Columns)
	for _, f := range list {
		calls := make([]string, len(f.Calls))
		for i, c := range f.Calls {
			calls[i] = fmt.Sprintf("0x%08x", c)
		}
		ghidra := "no"
		if f.InGhidra {
			ghidra = "yes"
		}
		_ = w.Write([]string{fmt.Sprintf("0x%08x", f.Start), fmt.Sprintf("0x%08x", f.End), strconv.Itoa(int(f.Size())),
			f.Kind, f.Name, f.NameFrom, f.Detail, strconv.Itoa(f.CalledBy), strings.Join(calls, " "),
			strings.Join(f.Imports, " "), ghidra, f.FoundBy})
	}
	w.Flush()
	return buf.Bytes()
}

// Summary is one line of counts: the trusted functions by kind and by how they were found, the candidates, and the bytes
// of the code section.
func (m *Map) Summary() string {
	kinds, found, cand := map[string]int{}, map[string]int{}, map[string]int{}
	compiler, jumps := 0, 0
	for _, f := range m.Functions {
		kinds[f.Kind]++
		found[f.FoundBy]++
		if strings.HasPrefix(f.Detail, "made by the compiler") {
			compiler++
		}
		if strings.HasPrefix(f.Detail, "only a jump") {
			jumps++
		}
	}
	for _, f := range m.Candidates {
		cand[f.FoundBy]++
	}
	return fmt.Sprintf("%d functions: %d program (%d only a jump, %d made by the compiler), %d catch block, "+
		"%d import thunk, %d rtl; found by ghidra %d, rtl %d, call %d, catch %d, initialiser %d. %d candidates (pointer %d, gap %d, call %d), not counted. Code 0x%08x to "+
		"0x%08x, %d bytes: %d in functions, %d in candidates, %d fill, %d other. %d listed starts outside the code.",
		len(m.Functions), kinds[KindProgram], jumps, compiler, kinds[KindCatch], kinds[KindImportThunk], kinds[KindRTL],
		found["ghidra"], found["rtl"], found["call"], found["catch"], found["initialiser"], len(m.Candidates), cand["pointer"], cand["gap"], cand["call"], m.CodeStart,
		m.CodeEnd, m.CodeEnd-m.CodeStart, m.Code.InFunctions, m.Code.InCandidates, m.Code.Fill, m.Code.Other,
		len(m.Ignored))
}

// ParseStarts reads a function start list: one 0x-prefixed hexadecimal address per line, # comments and blank lines
// skipped, duplicates dropped. A 16-bit list (segment:offset) is refused: this map is for PE programs.
func ParseStarts(r io.Reader) ([]uint32, error) {
	seen := map[uint32]bool{}
	var out []uint32
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, ":") {
			return nil, fmt.Errorf("line %d: %q is a 16-bit segment:offset address; the code map reads PE programs", n, line)
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(line), "0x"), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: %q is not an address", n, line)
		}
		if !seen[uint32(v)] {
			seen[uint32(v)] = true
			out = append(out, uint32(v))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, sc.Err()
}

// ParseRTL reads tables/rtl_symbols.csv: columns address and name, # comments skipped.
func ParseRTL(r io.Reader) (map[uint32]string, error) {
	var kept bytes.Buffer
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if !strings.HasPrefix(sc.Text(), "#") {
			kept.WriteString(sc.Text() + "\n")
		}
	}
	rows, err := csv.NewReader(&kept).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return map[uint32]string{}, nil
	}
	ai, ni := -1, -1
	for i, c := range rows[0] {
		switch strings.TrimSpace(strings.ToLower(c)) {
		case "address":
			ai = i
		case "name":
			ni = i
		}
	}
	if ai < 0 || ni < 0 {
		return nil, fmt.Errorf("rtl table: no address and name columns in %v", rows[0])
	}
	out := map[uint32]string{}
	for _, row := range rows[1:] {
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(row[ai]), "0x"), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("rtl table: %q is not an address", row[ai])
		}
		out[uint32(v)] = row[ni]
	}
	return out, nil
}
