package libmatch

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/object"
)

// opCallNear is the opcode of a near call with a 32-bit displacement.
const opCallNear = 0xe8

// Candidate is one function of a library, as the matcher compares it: its bytes, which of them the linker fills, and
// the calls whose target the library names.
type Candidate struct {
	// Name is the library's symbol name.
	Name string
	// Member is the library member (object file) that defines it.
	Member string
	// Code is the function's bytes, from its symbol to the next function symbol of the same section; nil when the
	// candidate comes from a signature store, which holds Length and Sum instead.
	Code []byte
	// Length and Sum describe the function when Code is nil.
	Length int
	Sum    Sum
	// Mask is parallel to Code; true marks a byte a relocation fills, which the comparison leaves out.
	Mask []bool
	// Whole is true when the function is the whole section: a section that matches counts even below MinBytes.
	Whole bool
	// Calls are the near calls to a named function: the offset of the 32-bit displacement and the callee's name.
	Calls []Call
}

// Size is the function's length in bytes.
func (c Candidate) Size() int {
	if c.Code != nil {
		return len(c.Code)
	}
	return c.Length
}

// fits reports whether view starts with the function, outside the bytes its relocations fill.
func (c Candidate) fits(view []byte) bool {
	if c.Code != nil {
		return equalOutside(view, c.Code, c.Mask)
	}
	return len(view) >= c.Length && sumOf(view, c.Mask, nil) == c.Sum
}

// Call is one near call of a candidate whose target the library names.
type Call struct {
	// Offset is where the 4-byte displacement starts inside the function.
	Offset int
	// Callee is the name of the function called.
	Callee string
}

// Candidates lists the functions a 32-bit object defines: every symbol that carries the function type in a code section
// that supplies bytes, running to the next such symbol of the section. Two symbols at one offset are aliases and each
// gets the same extent. Borland virtual segments are left out.
func Candidates(member string, obj *object.Object) []Candidate {
	var out []Candidate
	for si, seg := range obj.Segments {
		if !seg.Code || seg.Communal || len(seg.Data) == 0 {
			continue
		}
		var syms []object.Public
		for _, p := range obj.Publics {
			if p.Segment == si && !p.Untyped && int(p.Offset) < len(seg.Data) {
				syms = append(syms, p)
			}
		}
		sort.SliceStable(syms, func(i, j int) bool { return syms[i].Offset < syms[j].Offset })
		for _, p := range syms {
			end := len(seg.Data)
			for _, q := range syms {
				if q.Offset > p.Offset {
					end = int(q.Offset)
					break
				}
			}
			start := int(p.Offset)
			c := Candidate{
				Name: p.Name, Member: member, Code: seg.Data[start:end], Mask: seg.Mask[start:end],
				Whole: start == 0 && end == len(seg.Data),
			}
			for _, f := range seg.Fixups {
				at := int(f.Offset) - start
				if at >= 1 && at+4 <= len(c.Code) && int(f.Offset) < end && f.Relative && f.Width == 4 && f.Symbol != "" && c.Code[at-1] == opCallNear {
					c.Calls = append(c.Calls, Call{Offset: at, Callee: f.Symbol})
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// Window gives the bytes of the program from a function start, as many as the program holds there (up to what the
// longest candidate needs); nil when the address is not in the program.
type Window func(start uint32) []byte

// Row is one program function the library names.
type Row struct {
	Address uint32
	Name    string
}

// Result is what Match found: the rows in address order, and one line for each function worth saying something about.
type Result struct {
	Rows  []Row
	Lines []string
}

// found is one candidate that matched at a start.
type found struct {
	name, member string
	size         int
}

// Match finds the library's functions in the program. A candidate counts when its bytes, outside the ones a relocation
// fills, equal the program's at exactly one of the starts, and it is at least MinBytes long or is a whole section. Where
// several functions fit one start, the one that a caller's relocation names settles it. A function is then left out when a
// call in it names a library function that the result puts at another address: it matched by its shape alone.
func Match(starts []uint32, window Window, cands []Candidate) Result {
	return MatchWith(starts, window, cands, Options{})
}

// Options are the optional rules of MatchWith.
type Options struct {
	// Callees adds a second pass: a function below MinBytes, or one that fits several starts, is named when a library
	// function the first pass kept calls it by name from the call's target, the start is in the table, and the bytes there
	// equal the library function's.
	Callees bool
}

// MatchWith is Match with the optional rules of opts.
func MatchWith(starts []uint32, window Window, cands []Candidate, opts Options) Result {
	views := make([][]byte, len(starts))
	for i, s := range starts {
		views[i] = window(s)
	}
	hits := map[uint32][]found{}
	named := map[uint32]map[[2]string]bool{} // call target -> (callee, caller)
	callsFrom := map[[2]any][]calleeAt{}     // (start, caller) -> its named calls
	for _, c := range cands {
		size := c.Size()
		if size == 0 || (size < MinBytes && !c.Whole) {
			continue
		}
		at := -1
		count := 0
		for i, v := range views {
			if c.fits(v) {
				at, count = i, count+1
				if count > 1 {
					break
				}
			}
		}
		if count != 1 {
			continue
		}
		start := starts[at]
		hits[start] = append(hits[start], found{c.Name, c.Member, size})
		if size < MinBytes {
			continue
		}
		for _, call := range c.Calls {
			target := callTarget(views[at], start, call.Offset)
			if named[target] == nil {
				named[target] = map[[2]string]bool{}
			}
			named[target][[2]string{call.Callee, c.Name}] = true
			key := [2]any{start, c.Name}
			callsFrom[key] = append(callsFrom[key], calleeAt{call.Callee, target})
		}
	}
	res := resolve(hits, named, callsFrom)
	if opts.Callees {
		res = nameByCallers(res, starts, window, cands, callsFrom)
	}
	return res
}

// callTarget is the address a near call lands on, given the bytes from the function's start, the start, and where the
// 4-byte displacement lies. The displacement and the sum wrap on purpose: an address is a 32-bit quantity.
func callTarget(view []byte, start uint32, offset int) uint32 {
	disp := int32(binary.LittleEndian.Uint32(view[offset:])) //nolint:gosec // G115: two's complement
	return start + uint32(offset) + 4 + uint32(disp)         //nolint:gosec // G115: a small offset, wrapping sum
}

// callsElsewhere reports whether a call of c, placed at start, names a function the rows put at another address.
func callsElsewhere(c Candidate, view []byte, start uint32, rows []Row) bool {
	for _, call := range c.Calls {
		target := callTarget(view, start, call.Offset)
		for _, r := range rows {
			if r.Name == call.Callee && r.Address != target {
				return true
			}
		}
	}
	return false
}

// nameByCallers is the second pass of MatchWith. A library function that the first pass kept names the functions it
// calls: where the call lands is a start of the table, no row has that name or that address yet, and the library function
// of that name equals the program's bytes there, outside its relocations, the callee is named too, even below MinBytes.
// A name that two callers put at different addresses is left alone. The pass repeats while it finds something, because
// a function it names has calls of its own.
func nameByCallers(res Result, starts []uint32, window Window, cands []Candidate,
	callsFrom map[[2]any][]calleeAt) Result {
	isStart := map[uint32]bool{}
	for _, s := range starts {
		isStart[s] = true
	}
	byName := map[string][]Candidate{}
	for _, c := range cands {
		byName[c.Name] = append(byName[c.Name], c)
	}
	for {
		placed := map[string]bool{}
		taken := map[uint32]bool{}
		for _, r := range res.Rows {
			placed[r.Name], taken[r.Address] = true, true
		}
		type proposal struct {
			targets map[uint32]bool
			caller  string
		}
		proposals := map[string]*proposal{}
		var order []string
		for _, r := range res.Rows {
			for _, call := range callsFrom[[2]any{r.Address, r.Name}] {
				if placed[call.name] || taken[call.target] || !isStart[call.target] || len(byName[call.name]) == 0 {
					continue
				}
				p := proposals[call.name]
				if p == nil {
					p = &proposal{targets: map[uint32]bool{}, caller: r.Name}
					proposals[call.name] = p
					order = append(order, call.name)
				}
				p.targets[call.target] = true
			}
		}
		sort.Strings(order)
		added := false
		for _, name := range order {
			p := proposals[name]
			if len(p.targets) != 1 {
				continue
			}
			var target uint32
			for t := range p.targets {
				target = t
			}
			if taken[target] {
				continue
			}
			view := window(target)
			for _, c := range byName[name] {
				if !c.fits(view) || callsElsewhere(c, view, target, res.Rows) {
					continue
				}
				res.Rows = append(res.Rows, Row{target, name})
				res.Lines = append(res.Lines, fmt.Sprintf("0x%08x %s (%s, %d bytes, named by a call in %s)", target, name,
					c.Member, c.Size(), p.caller))
				for _, call := range c.Calls {
					key := [2]any{target, name}
					callsFrom[key] = append(callsFrom[key], calleeAt{call.Callee, callTarget(view, target, call.Offset)})
				}
				taken[target], placed[name], added = true, true, true
				break
			}
		}
		if !added {
			sort.Slice(res.Rows, func(i, j int) bool { return res.Rows[i].Address < res.Rows[j].Address })
			return res
		}
	}
}

// calleeAt is a named call and the address it lands on.
type calleeAt struct {
	name   string
	target uint32
}

// equalOutside reports whether view starts with code at every byte the mask does not cover.
func equalOutside(view, code []byte, mask []bool) bool {
	if len(view) < len(code) {
		return false
	}
	for i, b := range code {
		if !mask[i] && view[i] != b {
			return false
		}
	}
	return true
}

func resolve(hits map[uint32][]found, named map[uint32]map[[2]string]bool, callsFrom map[[2]any][]calleeAt) Result {
	var res Result
	addrs := make([]uint32, 0, len(hits))
	for a := range hits {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	for _, a := range addrs {
		names := distinct(hits[a])
		if len(names) == 1 {
			f := hits[a][0]
			res.Lines = append(res.Lines, fmt.Sprintf("0x%08x %s (%s, %d bytes)", a, f.name, f.member, f.size))
			res.Rows = append(res.Rows, Row{a, f.name})
			continue
		}
		byCaller := intersect(calleeNames(named[a]), names)
		if len(byCaller) != 1 {
			res.Lines = append(res.Lines, fmt.Sprintf("0x%08x matches several functions, left out: %s", a, strings.Join(names, " ")))
			continue
		}
		var callers []string
		for k := range named[a] {
			if k[0] == byCaller[0] {
				callers = append(callers, k[1])
			}
		}
		sort.Strings(callers)
		res.Lines = append(res.Lines, fmt.Sprintf("0x%08x %s (one of %s; %s calls it by that name)", a, byCaller[0],
			strings.Join(names, " "), strings.Join(callers, " ")))
		res.Rows = append(res.Rows, Row{a, byCaller[0]})
	}
	for {
		where := map[string]map[uint32]bool{}
		for _, r := range res.Rows {
			if where[r.Name] == nil {
				where[r.Name] = map[uint32]bool{}
			}
			where[r.Name][r.Address] = true
		}
		var kept []Row
		dropped := false
		for _, r := range res.Rows {
			if wrongCall(callsFrom[[2]any{r.Address, r.Name}], where) {
				res.Lines = append(res.Lines, fmt.Sprintf("0x%08x %s left out: a call in it names a function that the table puts elsewhere",
					r.Address, r.Name))
				dropped = true
				continue
			}
			kept = append(kept, r)
		}
		res.Rows = kept
		if !dropped {
			return res
		}
	}
}

// wrongCall reports whether a call lands on an address other than where the table puts the function it names.
func wrongCall(calls []calleeAt, where map[string]map[uint32]bool) bool {
	for _, c := range calls {
		if at, ok := where[c.name]; ok && !at[c.target] {
			return true
		}
	}
	return false
}

func distinct(fs []found) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if !seen[f.name] {
			seen[f.name] = true
			out = append(out, f.name)
		}
	}
	sort.Strings(out)
	return out
}

func calleeNames(m map[[2]string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for k := range m {
		if !seen[k[0]] {
			seen[k[0]] = true
			out = append(out, k[0])
		}
	}
	sort.Strings(out)
	return out
}

// intersect returns the names both sorted lists hold, in order.
func intersect(a, b []string) []string {
	in := map[string]bool{}
	for _, s := range b {
		in[s] = true
	}
	var out []string
	for _, s := range a {
		if in[s] {
			out = append(out, s)
		}
	}
	return out
}
