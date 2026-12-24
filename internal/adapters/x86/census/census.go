// Package census sorts the unmatched functions of a 32-bit x86 program by shape, so a project can see where small,
// regular functions wait to be matched and which rows are not functions a person would write at all. It reads the
// target's bytes and decodes them; it never compiles and never judges a match.
//
// The shapes, decided from the instructions in the function's declared extent:
//
//   - thunk: the first instruction is an unconditional jmp (to another function or through the import table);
//   - fragment: no ret, and the last instruction is an unconditional jmp (for example an unwind funclet,
//     lea ecx,[ebp-N]; jmp); a piece of a larger function rather than a function of its own;
//   - leaf: ends in ret and makes no call;
//   - one-call: ends in ret and makes exactly one call;
//   - calls: ends in ret and makes more than one call;
//   - no-return: decodes, but neither returns nor jumps away at its end;
//   - undecoded: the bytes do not decode as 32-bit code.
package census

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Shape is the census class of one function.
type Shape string

// The shapes, in the order a summary lists them.
const (
	ShapeLeaf      Shape = "leaf"
	ShapeOneCall   Shape = "one-call"
	ShapeCalls     Shape = "calls"
	ShapeThunk     Shape = "thunk"
	ShapeFragment  Shape = "fragment"
	ShapeNoReturn  Shape = "no-return"
	ShapeUndecoded Shape = "undecoded"
)

// Order is the fixed order of the shapes in a summary.
var Order = []Shape{ShapeLeaf, ShapeOneCall, ShapeCalls, ShapeThunk, ShapeFragment, ShapeNoReturn, ShapeUndecoded}

// Classify decodes code, the whole declared extent of one function, and returns its shape.
func Classify(code []byte) Shape {
	if len(code) == 0 {
		return ShapeUndecoded
	}
	calls, rets := 0, 0
	var last x86asm.Op
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		// x86asm answers some bytes it cannot decode (a lone 0x0f, an instruction cut off by the end) with no error and
		// op 0, so that is undecoded too.
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return ShapeUndecoded
		}
		if at == 0 && inst.Op == x86asm.JMP {
			return ShapeThunk
		}
		switch inst.Op {
		case x86asm.CALL:
			calls++
		case x86asm.RET, x86asm.LRET:
			rets++
		}
		last = inst.Op
		at += inst.Len
	}
	switch {
	case rets == 0 && last == x86asm.JMP:
		return ShapeFragment
	case rets == 0:
		return ShapeNoReturn
	case calls == 0:
		return ShapeLeaf
	case calls == 1:
		return ShapeOneCall
	default:
		return ShapeCalls
	}
}

// Row is one program function of a project's function table.
type Row struct {
	Address uint32
	Size    int
}

// ReadTable reads a function table as `reddington-x86gate map` writes it (tables/functions.csv) and keeps the rows of
// kind "program", or "game" in tables written before `map`: the run-time library, import thunks and other kinds are
// counted elsewhere. Lines starting with # are comments.
func ReadTable(r io.Reader) ([]Row, error) {
	cr := csv.NewReader(r)
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("read the table's header: %w", err)
	}
	col := map[string]int{}
	for i, name := range header {
		col[strings.TrimSpace(name)] = i
	}
	for _, need := range []string{"address", "size", "kind"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("the table has no %q column", need)
		}
	}
	var rows []Row
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read the table: %w", err)
		}
		if k := rec[col["kind"]]; k != "program" && k != "game" {
			continue
		}
		addr, err := strconv.ParseUint(strings.TrimPrefix(rec[col["address"]], "0x"), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", rec[col["address"]], err)
		}
		size, err := strconv.Atoi(rec[col["size"]])
		if err != nil || size < 0 {
			return nil, fmt.Errorf("size %q of %s: not a size", rec[col["size"]], rec[col["address"]])
		}
		rows = append(rows, Row{Address: uint32(addr), Size: size})
	}
	return rows, nil
}

// Entry is one unmatched function and its shape.
type Entry struct {
	Address uint32
	Size    int
	Shape   Shape
}

// Total is how many functions, and bytes, a shape holds.
type Total struct {
	Functions int
	Bytes     int
}

// Result is a census: every unmatched function with its shape, sorted by address, and the totals per shape.
type Result struct {
	Entries []Entry
	Totals  map[Shape]Total
	// Matched is the number of table rows left out because they are matched already.
	Matched int
}

// Reader returns n bytes of the target at the virtual address va.
type Reader func(va uint32, n int) ([]byte, error)

// Count classifies every row that matched does not hold, reading its bytes with read.
func Count(rows []Row, matched map[uint32]bool, read Reader) (Result, error) {
	res := Result{Totals: map[Shape]Total{}}
	for _, r := range rows {
		if matched[r.Address] {
			res.Matched++
			continue
		}
		code, err := read(r.Address, r.Size)
		if err != nil {
			return Result{}, fmt.Errorf("read 0x%08x: %w", r.Address, err)
		}
		s := Classify(code)
		res.Entries = append(res.Entries, Entry{Address: r.Address, Size: r.Size, Shape: s})
		t := res.Totals[s]
		t.Functions++
		t.Bytes += r.Size
		res.Totals[s] = t
	}
	sort.Slice(res.Entries, func(i, j int) bool { return res.Entries[i].Address < res.Entries[j].Address })
	return res, nil
}

// Summary is the census in one line: the unmatched functions and bytes, then each shape in Order.
func (r Result) Summary() string {
	total := Total{}
	parts := make([]string, 0, len(Order))
	for _, s := range Order {
		t := r.Totals[s]
		total.Functions += t.Functions
		total.Bytes += t.Bytes
		parts = append(parts, fmt.Sprintf("%s %d (%d bytes)", s, t.Functions, t.Bytes))
	}
	return fmt.Sprintf("%d unmatched functions, %d bytes (%d matched left out): %s", total.Functions, total.Bytes, r.Matched,
		strings.Join(parts, ", "))
}

// WriteCSV writes the entries as address,size,shape, one per line, after a header line. It holds no bytes.
func (r Result) WriteCSV(w io.Writer) error {
	if _, err := fmt.Fprintln(w, "address,size,shape"); err != nil {
		return err
	}
	for _, e := range r.Entries {
		if _, err := fmt.Fprintf(w, "0x%08x,%d,%s\n", e.Address, e.Size, e.Shape); err != nil {
			return err
		}
	}
	return nil
}
