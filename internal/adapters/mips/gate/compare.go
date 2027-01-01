package gate

import (
	"encoding/binary"
	"fmt"

	"reddington/internal/adapters/mips/elfobj"
)

// returnWord is "jr $ra".
const returnWord = 0x03e00008

// comparison resolves the relocations of one object function against the target and the symbol map.
type comparison struct {
	fn    Function
	f     elfobj.Function
	order binary.ByteOrder
	cfg   Config
}

// symbol is the address of a named symbol: the map first, then, when the run allows it, the address the name states.
func (c comparison) symbol(name string) (uint32, bool) {
	if v, ok := c.cfg.Symbols[name]; ok {
		return v, true
	}
	if !c.cfg.SymbolsFromNames {
		return 0, false
	}
	m := addressNameRe.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	v, err := word("0x" + m[1])
	return v, err == nil
}

// target is the address a relocation refers to (symbol plus addend), and false when the gate cannot know it: a symbol
// the map does not hold, or a place in the object's own data, whose address the linker chooses.
func (c comparison) target(r elfobj.Reloc) (uint32, bool) {
	addend := uint32(r.Addend) //nolint:gosec // G115: addresses wrap at 32 bits
	s := r.Symbol
	if s.Name != "" {
		if s.Name == c.f.Name {
			return c.fn.Address + addend, true
		}
		if v, ok := c.symbol(s.Name); ok {
			return v + addend, true
		}
		return 0, false
	}
	// A section symbol of .text names a place in the object's code. Only a place inside this function is known: where the
	// linker puts the object's other functions is not.
	at := uint64(s.Value) + uint64(addend)
	if s.Section == ".text" && at >= uint64(c.f.Offset) && at < uint64(c.f.Offset)+uint64(len(c.f.Bytes)) {
		return c.fn.Address + uint32(at) - c.f.Offset, true //nolint:gosec // G115: inside the function
	}
	return 0, false
}

// relocated returns the word the linker would write for r over got, the mask of the field bits, and whether the value is
// known. When it is not, the field is what the gate cannot check.
func (c comparison) relocated(r elfobj.Reloc, got uint32) (want, field uint32, known bool, err error) {
	switch r.Type {
	case elfobj.R32:
		field = 0xffffffff
	case elfobj.R26:
		field = 0x03ffffff
	case elfobj.HI16, elfobj.LO16, elfobj.GPRel16, elfobj.Literal:
		field = 0x0000ffff
	default:
		return 0, 0, false, fmt.Errorf("the object has a relocation of type %d, which the gate does not check", r.Type)
	}
	if r.Unpaired || r.Type == elfobj.Literal {
		return got, field, false, nil
	}
	s, ok := c.target(r)
	if !ok {
		return got, field, false, nil
	}
	var v uint32
	switch r.Type {
	case elfobj.R32:
		v = s
	case elfobj.R26:
		pc := c.fn.Address + r.Offset + 4
		if s&3 != 0 || s&0xf0000000 != pc&0xf0000000 {
			return got, field, false, fmt.Errorf("a jump at 0x%08x cannot reach 0x%08x", c.fn.Address+r.Offset, s)
		}
		v = s >> 2
	case elfobj.HI16:
		v = (s + 0x8000) >> 16
	case elfobj.LO16:
		v = s
	case elfobj.GPRel16:
		gp, ok := c.symbol("_gp")
		// A GP-relative reference to the object's own data also depends on the object's own gp value: not checked.
		if !ok || r.Symbol.Name == "" {
			return got, field, false, nil
		}
		if d := int64(s) - int64(gp); d < -0x8000 || d > 0x7fff {
			return got, field, false, fmt.Errorf("%q is out of reach of _gp", r.Symbol.Name)
		}
		v = s - gp
	}
	return got&^field | v&field, field, true, nil
}

// compare checks the object function f against target, the bytes of fn in the program. Both have fn.Size bytes when the
// verdict is Same: every word is equal once the relocations the gate can resolve are applied, and the fields it cannot
// resolve are counted as masked and limited by Config.MaxMasked.
func compare(cfg Config, fn Function, f elfobj.Function, order binary.ByteOrder, target []byte) (Verdict, error) {
	c := comparison{fn: fn, f: f, order: order, cfg: cfg}
	d := &Distance{Size: abs(len(f.Bytes) - fn.Size)}
	relocs := map[uint32]elfobj.Reloc{}
	for _, r := range f.Relocs {
		if _, twice := relocs[r.Offset]; twice {
			return Verdict{Reason: fmt.Sprintf("two relocations at byte %d", r.Offset)}, nil
		}
		relocs[r.Offset] = r
	}
	var v Verdict
	fault := ""
	note := func(at int, reason string) {
		if fault == "" {
			fault = reason
			v.FirstDiff = &at
		}
	}
	for at := 0; at+4 <= len(f.Bytes) && at+4 <= len(target); at += 4 {
		got := order.Uint32(f.Bytes[at:])
		found := order.Uint32(target[at:])
		address := fn.Address + uint32(at) //nolint:gosec // G115: inside the function
		r, has := relocs[uint32(at)]       //nolint:gosec // G115: inside the function
		if !has {
			if got != found {
				d.Words++
				note(at, fmt.Sprintf("word at 0x%08x differs", address))
			}
			continue
		}
		want, field, known, err := c.relocated(r, got)
		if err != nil {
			d.References++
			note(at, err.Error())
			continue
		}
		name := r.Symbol.Name
		if name == "" {
			name = r.Symbol.Section
		}
		switch {
		case (got^found)&^field != 0:
			d.Words++
			note(at, fmt.Sprintf("word at 0x%08x differs", address))
		case !known:
			d.Masked++
			v.Masked += maskedBytes(field)
			if v.FirstMasked == "" {
				v.FirstMasked = name
			}
		case want != found:
			d.References++
			note(at, fmt.Sprintf("relocation at 0x%08x to %q: expected 0x%x in the field, the target has 0x%x", address, name,
				want&field, found&field))
		default:
			v.Resolved++
		}
	}
	miss := func(reason string) (Verdict, error) {
		v.Reason, v.Distance = reason, d
		return v, nil
	}
	switch {
	case len(f.Bytes) != fn.Size:
		return miss(fmt.Sprintf("size differs: the object's function %q is %d bytes, declared %d", f.Name, len(f.Bytes), fn.Size))
	case fn.Gap > fn.Size && (fn.Size < 8 || order.Uint32(f.Bytes[fn.Size-8:]) != returnWord):
		// A declared size short of the gap must be the function's real end.
		return miss(fmt.Sprintf("the function does not end in jr $ra and its delay slot at size %d", fn.Size))
	case fault != "":
		return miss(fault)
	case v.Masked > cfg.MaxMasked:
		return miss(fmt.Sprintf("%d masked bytes exceed the limit of %d; first unresolved reference is to %q", v.Masked,
			cfg.MaxMasked, v.FirstMasked))
	}
	v.Same = true
	v.Reason = fmt.Sprintf("%d bytes at 0x%08x (resolved %d, masked %d)", fn.Size, fn.Address, v.Resolved, v.Masked)
	if fn.Gap > fn.Size {
		v.Reason += fmt.Sprintf("; bytes %d..%d follow the function (not verified)", fn.Size, fn.Gap)
	}
	return v, nil
}

// maskedBytes is the number of bytes a relocated field covers.
func maskedBytes(field uint32) int {
	if field == 0x0000ffff {
		return 2
	}
	return 4
}

func abs(n int) int {
	return max(n, -n)
}
