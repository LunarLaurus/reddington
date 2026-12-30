package gate

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
)

// isNE reports whether the file at path is a 16-bit Windows program. A file that cannot be read is left to the PE path,
// which reports the error.
func isNE(path string) bool {
	f, err := os.Open(path) //nolint:gosec // G304: the target path is the verifier's own argument
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 0x40)
	if _, err := f.ReadAt(head, 0); err != nil || head[0] != 'M' || head[1] != 'Z' {
		return false
	}
	sig := make([]byte, 2)
	if _, err := f.ReadAt(sig, int64(binary.LittleEndian.Uint32(head[0x3c:]))); err != nil {
		return false
	}
	return sig[0] == 'N' && sig[1] == 'E'
}

// check16 runs the gate on a 16-bit Windows program. The function is named by segment:offset; Config.Symbols holds the
// program's public symbols in the same form (segment<<16 | offset), as read from its .SYM file.
//
// Every reference the object makes is resolved against the program, never masked when it can be checked:
//   - an offset to a public: the bytes equal the public's offset; a DS-relative access needs the public in DGROUP, a near
//     call needs it in the same segment;
//   - a segment or the segment half of a far pointer: the loader's relocation at that site names the public's segment (the
//     linker writes a far call's offset itself, so its offset half is compared as an offset);
//   - an offset into the module's own initialised data (CONST, _DATA): the program's bytes there equal the object's, with
//     their own fixups resolved by the same rules;
//   - an offset into the module's own uninitialised data (_BSS, a static): the address lies in DGROUP, is not any public's,
//     and every use agrees on where the segment starts.
//
// A site the program relocates that the object does not is a difference. Anything else is masked and counted.
func check16(ctx context.Context, cfg Config, run Runner) (Verdict, error) {
	raw, err := os.ReadFile(cfg.Target) //nolint:gosec // G304: the target path is the verifier's own argument
	if err != nil {
		return Verdict{}, fmt.Errorf("read target: %w", err)
	}
	img, err := ne.Parse(raw)
	if err != nil {
		return Verdict{}, fmt.Errorf("target %s: %w", filepath.Base(cfg.Target), err)
	}
	if !cfg.Function.Segmented() {
		return Verdict{}, fmt.Errorf("the target is a 16-bit program: function %s needs a segment:offset address, not %q",
			cfg.Function.Name, cfg.Function.AddressText)
	}
	seg, off, err := ParseSegmentOffset(cfg.Function.AddressText)
	if err != nil {
		return Verdict{}, err
	}
	target, err := img.Bytes(int(seg), int(off), cfg.Function.Size)
	if err != nil {
		return Verdict{}, fmt.Errorf("target bytes: %w", err)
	}
	obj, err := Compile(ctx, cfg, run)
	if err != nil {
		return Verdict{}, err
	}
	if cfg.Function, err = withHeader(cfg.Function); err != nil {
		return Verdict{}, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
	}
	f, err := Select(obj, cfg.Function)
	if err != nil {
		if errors.Is(err, object.ErrNotFound) || errors.Is(err, object.ErrAmbiguous) {
			return Verdict{Reason: err.Error()}, nil
		}
		return Verdict{}, &CompileError{Err: err}
	}
	c := &compare16{img: img, obj: obj, seg: int(seg), off: int(off), syms: cfg.Symbols, names: nameRule16(cfg),
		imports: cfg.Imports, bssBase: map[int]int{}}
	src, err := os.ReadFile(cfg.Function.Source) //nolint:gosec // G304: the source path was checked by Compile to lie inside the scratch tree
	if err != nil {
		return Verdict{}, fmt.Errorf("read source: %w", err)
	}
	_, c.based = stripBased(src)
	v := c.run(f, target, cfg.Function, cfg.MaxMasked)
	if !v.Same {
		d := c.distance(f, target, cfg.Function.Size)
		d.Masked = max(c.msk-cfg.MaxMasked, 0)
		if d.Total() == 0 {
			d.References = 1 // every other refusal of a 16-bit function is of what a site refers to
		}
		v.Distance = &d
		code, covered := c.compared(f, cfg.Function.Size)
		v.Wrong = Wrong16(code, covered, target, c.relocated(target))
		v.Lines = f.Lines
	}
	return v, nil
}

type compare16 struct {
	// based are the based externs of the function's source.
	based    []basedDecl
	img      *ne.Image
	obj      *object.Object
	seg, off int
	syms     map[string]uint32
	// names reads segment:offset from a name such as fn_0007a37c that the symbol file does not have; nil when the run
	// does not read names (--symbols-from-names).
	names   func(string) (uint32, bool)
	imports map[string]omf.Import
	// bssBase is where each of the module's uninitialised segments starts in its program segment, as the first use found it.
	bssBase map[int]int
	// farSeg is the program segment each of the module's far data segments became, learnt from the selector the loader
	// writes for it; farUses are the offsets into those segments, checked once the whole function has been read.
	farSeg  map[int]int
	farUses []farUse
	// starts are, per module data segment, the offsets where an item begins: every offset the function refers to and every
	// fixup inside the segment. An item ends where the next begins, so only the bytes this function's references reach are
	// compared; the original module held other functions' data between them.
	starts                                map[int][]int
	resolved, selfSegment, dataBytes, msk int
	// code is the function under comparison, for offsets into its own code (a switch's jump table).
	code object.Function
}

// itemStarts collects where the items of each module data segment begin.
func (c *compare16) itemStarts(f object.Function) {
	c.starts = map[int][]int{}
	for _, fx := range f.Fixups {
		if fx.TargetSegment > 0 && fx.Kind == object.FixupOffset && int(fx.Offset)+2 <= len(f.Bytes) {
			ls := fx.TargetSegment - 1
			c.starts[ls] = append(c.starts[ls], int(binary.LittleEndian.Uint16(f.Bytes[fx.Offset:]))+int(fx.Displacement))
		}
	}
	for ls, s := range c.obj.Segments {
		for _, fx := range s.Fixups {
			c.starts[ls] = append(c.starts[ls], int(fx.Offset))
		}
	}
	for ls := range c.starts {
		sort.Ints(c.starts[ls])
	}
}

// itemEnd is where the item of module segment ls that begins at addend ends.
func (c *compare16) itemEnd(ls, addend int) int {
	end := len(c.obj.Segments[ls].Data)
	for _, s := range c.starts[ls] {
		if s > addend && s < end {
			return s
		}
	}
	return end
}

// farUse is an offset into one of the module's far data segments: the fixup's position, the segment, the object's offset
// inside it and the program's.
type farUse struct{ pos, ls, addend, got int }

// farClass reports whether a module segment is far data (class FAR_DATA or FAR_BSS), a segment of its own outside DGROUP.
func farClass(s *object.Segment) bool {
	return len(s.Class) > 4 && strings.EqualFold(s.Class[:4], "FAR_")
}

func (c *compare16) run(f object.Function, target []byte, fn Function, maxMasked int) Verdict {
	if len(f.Bytes) > fn.Size && trailingNops(f, fn.Size) {
		f.Bytes, f.Mask = f.Bytes[:fn.Size], f.Mask[:fn.Size]
	}
	at := fmt.Sprintf("%d:%04x", c.seg, c.off)
	if len(f.Bytes) != fn.Size {
		return Verdict{Reason: fmt.Sprintf("size differs: the object's function %q is %d bytes, declared %d", f.Name,
			len(f.Bytes), fn.Size)}
	}
	fault := func(pos int, why string) Verdict {
		return Verdict{Resolved: c.resolved, SelfSegment: c.selfSegment, DataBytes: c.dataBytes, Masked: c.msk,
			FirstDiff: &pos, Reason: fmt.Sprintf("byte %d (%d:%04x): %s", pos, c.seg, c.off+pos, why)}
	}
	c.code = f
	c.itemStarts(f)
	ds := dsRelative(f.Bytes)
	holds := c.dsAt(target, ds)
	covered := make([]bool, len(f.Bytes))
	for _, fx := range f.Fixups {
		for k := 0; k < fx.Width && int(fx.Offset)+k < len(covered); k++ {
			covered[int(fx.Offset)+k] = true
		}
		if nearCall(fx, f.Bytes, target) {
			covered[fx.Offset-1] = true
			if why := c.translatedCall(fx, f.Bytes, target); why != "" {
				return fault(int(fx.Offset)-1, why)
			}
			continue
		}
		if why := c.fixup(fx, f.Bytes, target, holds(int(fx.Offset))); why != "" {
			return fault(int(fx.Offset), why)
		}
	}
	for _, u := range c.farUses {
		ps, ok := c.farSeg[u.ls]
		if !ok {
			return fault(u.pos, fmt.Sprintf("an offset into the module's far segment %s, whose selector the function never "+
				"loads, so its place in the program is not known", c.obj.Segments[u.ls].Name))
		}
		if why := c.ownSegment(u.ls, ps, u.addend, u.got); why != "" {
			return fault(u.pos, why)
		}
	}
	if why := c.checkBased(f); why != "" {
		return fault(0, why)
	}
	relocs := c.img.Segments[c.seg-1].Relocs
	for i := range target {
		if _, ok := relocs[uint16(c.off+i)]; ok && !covered[i] { //nolint:gosec // G115: inside a 64 KiB segment
			return fault(i, "the program relocates this site and the object has no fixup here")
		}
	}
	for i, b := range f.Bytes {
		if !covered[i] && b != target[i] {
			return fault(i, fmt.Sprintf("differs: %02x, the program has %02x", b, target[i]))
		}
	}
	v := Verdict{Resolved: c.resolved, SelfSegment: c.selfSegment, DataBytes: c.dataBytes, Masked: c.msk}
	if c.msk > maxMasked {
		v.Reason = fmt.Sprintf("%d masked bytes exceed the limit of %d", c.msk, maxMasked)
		return v
	}
	v.Same = true
	v.Reason = fmt.Sprintf("%d bytes at %s (resolved %d, masked %d)", fn.Size, at, c.resolved, c.msk)
	if c.selfSegment > 0 {
		v.Reason += fmt.Sprintf("; %d references to the module's own uninitialised data", c.selfSegment)
	}
	if c.dataBytes > 0 {
		v.Reason += fmt.Sprintf("; %d bytes of the module's own data equal the program", c.dataBytes)
	}
	return v
}

// fixup checks one fixup of the function and returns why it fails, or "" when it is resolved or masked.
func (c *compare16) fixup(fx object.Fixup, code, target []byte, dsHolds int) string {
	site := c.off + int(fx.Offset)
	if int(fx.Offset)+fx.Width > len(target) {
		return "a fixup runs past the function's end"
	}
	addend := int(binary.LittleEndian.Uint16(code[fx.Offset:])) + int(fx.Displacement)
	got := int(binary.LittleEndian.Uint16(target[fx.Offset:]))
	switch {
	case fx.Group == "DGROUP" && fx.Kind == object.FixupSegment:
		r, ok := c.img.Segments[c.seg-1].Relocs[uint16(site)] //nolint:gosec // G115: inside a 64 KiB segment
		if !ok || r.Additive || r.Source != ne.SourceSegment || r.Kind != ne.TargetInternal || int(r.Segment) != c.img.AutoData {
			return "the object loads DGROUP's selector, the program does not here"
		}
		c.resolved++
		return ""
	case fx.Symbol != "":
		a, ok := c.lookup(fx.Symbol)
		if imp, isImport := c.imports[fx.Symbol]; !ok && isImport {
			return c.toImport(fx, site, addend, imp)
		}
		if !ok {
			c.msk += fx.Width
			return ""
		}
		return c.toPublic(fx, c.seg, site, addend, got, int(a>>16), int(a&0xffff), dsHolds)
	case fx.TargetSegment > 0 && fx.Kind == object.FixupOffset && !fx.Relative:
		return c.toOwnData(int(fx.Offset), fx.TargetSegment-1, addend, got)
	// A jump or call to a label of the function, which an assembler can leave to the linker.
	case fx.TargetSegment > 0 && fx.Kind == object.FixupOffset && fx.Relative && fx.Width == 2 &&
		fx.TargetSegment-1 == c.code.Segment:
		in := addend - int(c.code.Offset)
		if in < 0 || in >= len(c.code.Bytes) {
			return "a jump to the module's code outside the function: not checked by the 16-bit gate yet"
		}
		if _, relocated := c.img.Segments[c.seg-1].Relocs[uint16(site)]; relocated { //nolint:gosec // G115: inside a 64 KiB segment
			return "the program relocates this site, so it is not a jump inside the function"
		}
		if want := (in - int(fx.Offset) - 2) & 0xffff; got != want {
			return fmt.Sprintf("a jump into the function: expected %04x, the program has %04x", want, got)
		}
		c.resolved++
		return ""
	case fx.TargetSegment > 0 && fx.Kind == object.FixupSegment:
		return c.selectorOf(fx.TargetSegment-1, c.seg, site)
	}
	c.msk += fx.Width
	return ""
}

// nearCall reports whether the object's call far (9a and a 16:16 pointer fixup) is, in the program, the near form
// Microsoft's linker writes for a far call into the same segment: nop; push cs; call near (90 0e e8), the same length.
func nearCall(fx object.Fixup, code, target []byte) bool {
	at := int(fx.Offset)
	return fx.Kind == object.FixupPointer && at >= 1 && at+4 <= len(target) && code[at-1] == 0x9a &&
		target[at-1] == 0x90 && target[at] == 0x0e && target[at+1] == 0xe8
}

// lookup is a public's segment<<16|offset: from the symbol file, or, when names are read, from the name itself. A name
// that spells a segment the program does not have stays unresolved.
func (c *compare16) lookup(name string) (uint32, bool) {
	if a, ok := c.syms[name]; ok {
		return a, true
	}
	if c.names == nil {
		return 0, false
	}
	a, ok := c.names(name)
	if seg := int(a >> 16); !ok || seg < 1 || seg > len(c.img.Segments) {
		return 0, false
	}
	return a, true
}

// nameRule16 is how a name spells an address on this run: the compiler family's rule when --symbols-from-names is set,
// and nil when it is not.
func nameRule16(cfg Config) func(string) (uint32, bool) {
	if !cfg.SymbolsFromNames {
		return nil
	}
	if names := cfg.resolver().names; names != nil {
		return names
	}
	return family.AddressFromName
}

// translatedCall checks a far call the linker made near: the target is a public in this function's own segment, and the
// near call's displacement reaches it.
func (c *compare16) translatedCall(fx object.Fixup, code, target []byte) string {
	a, ok := c.lookup(fx.Symbol)
	if fx.Symbol == "" || !ok {
		c.msk += 5
		return ""
	}
	ts, to := int(a>>16), int(a&0xffff)
	if ts != c.seg {
		return fmt.Sprintf("the linker made this far call near, so its target is in segment %d, but %s is in segment %d",
			c.seg, fx.Symbol, ts)
	}
	addend := int(binary.LittleEndian.Uint16(code[fx.Offset:])) + int(fx.Displacement)
	next := c.off + int(fx.Offset) + 4
	if got := int(binary.LittleEndian.Uint16(target[fx.Offset+2:])); got != (to+addend-next)&0xffff {
		return fmt.Sprintf("%s is at %d:%04x, the near call reaches %d:%04x", fx.Symbol, ts, to, c.seg, (next+got)&0xffff)
	}
	c.resolved++
	return ""
}

// toPublic checks a reference to a public symbol at ts:to.
// dsHolds is the segment DS holds at a DS-relative memory operand, dsUnknown, or notThroughDS.
func (c *compare16) toPublic(fx object.Fixup, seg, site, addend, got, ts, to, dsHolds int) string {
	name := fx.Symbol
	relocs := c.img.Segments[seg-1].Relocs
	segmentAt := func(at int) string {
		r, ok := relocs[uint16(at)] //nolint:gosec // G115: inside a 64 KiB segment
		switch {
		case !ok:
			return fmt.Sprintf("%s is in segment %d, and the program has no segment relocation here", name, ts)
		case r.Source != ne.SourceSegment || r.Kind != ne.TargetInternal:
			return fmt.Sprintf("the program relocates this site to something other than a segment of its own (%+v)", r)
		case int(r.Segment) != ts:
			return fmt.Sprintf("%s is in segment %d, the program loads segment %d here", name, ts, r.Segment)
		}
		return ""
	}
	switch fx.Kind {
	case object.FixupOffset:
		if _, ok := relocs[uint16(site)]; ok { //nolint:gosec // G115: inside a 64 KiB segment
			return "the program relocates this site, so it is not a fixed offset"
		}
		want := to + addend
		if fx.Relative {
			if ts != seg {
				return fmt.Sprintf("a near call to %s, which is in segment %d, not %d", name, ts, seg)
			}
			want = to + addend - (site + 2)
		} else if dsHolds != notThroughDS && ts != dsHolds {
			return c.wrongDS(name, ts, dsHolds)
		}
		if got != want&0xffff {
			return fmt.Sprintf("%s is at %d:%04x, the program has offset %04x", name, ts, to, got)
		}
	case object.FixupSegment:
		if why := segmentAt(site); why != "" {
			return why
		}
	case object.FixupPointer:
		if got != (to+addend)&0xffff {
			return fmt.Sprintf("%s is at %d:%04x, the program calls offset %04x", name, ts, to, got)
		}
		if why := segmentAt(site + 2); why != "" {
			return why
		}
		if !c.img.Segments[ts-1].Code {
			return fmt.Sprintf("a far call to %s, which is in data segment %d", name, ts)
		}
	default:
		c.msk += fx.Width
		return ""
	}
	c.resolved++
	return ""
}

// toImport checks a far call to a function of another module that an import library names: the program must relocate the
// call's 16:16 pointer to that module's same ordinal, or the same entry name.
func (c *compare16) toImport(fx object.Fixup, site, addend int, imp omf.Import) string {
	name := fx.Symbol
	// An offset fixup against an import is a constant of that module, such as KERNEL's __AHINCR.
	constant := fx.Kind == object.FixupOffset && !fx.Relative
	if constant {
		r, ok := c.img.Segments[c.seg-1].Relocs[uint16(site)] //nolint:gosec // G115: inside a 64 KiB segment
		// An additive site, or a value added to the constant in the object, would be a number this check does not read.
		constant = ok && r.Source == ne.SourceOffset && !r.Additive && addend == 0
	}
	if fx.Kind != object.FixupPointer && !constant {
		return fmt.Sprintf("%s is a function of %s, but this is not a far call to it", name, imp.Module)
	}
	r, ok := c.img.Segments[c.seg-1].Relocs[uint16(site)] //nolint:gosec // G115: inside a 64 KiB segment
	switch {
	case !ok:
		return fmt.Sprintf("%s is imported from %s, but the program has no relocation here", name, imp.Module)
	case r.Kind != ne.TargetOrdinal && r.Kind != ne.TargetName:
		return fmt.Sprintf("%s is imported from %s, but the program relocates this call to a segment of its own", name, imp.Module)
	case !strings.EqualFold(r.Module, imp.Module):
		return fmt.Sprintf("%s is imported from %s, the program calls into %s here", name, imp.Module, r.Module)
	case imp.Name == "" && (r.Kind != ne.TargetOrdinal || r.Ordinal != imp.Ordinal):
		return fmt.Sprintf("%s is %s.%d, the program calls %s", name, imp.Module, imp.Ordinal, describeImport(r))
	case imp.Name != "" && (r.Kind != ne.TargetName || !strings.EqualFold(r.Name, imp.Name)):
		return fmt.Sprintf("%s is %s!%s, the program calls %s", name, imp.Module, imp.Name, describeImport(r))
	}
	c.resolved++
	return ""
}

// describeImport writes an imported relocation target as MODULE.ordinal or MODULE!name.
func describeImport(r ne.Reloc) string {
	if r.Kind == ne.TargetOrdinal {
		return fmt.Sprintf("%s.%d", r.Module, r.Ordinal)
	}
	return fmt.Sprintf("%s!%s", r.Module, r.Name)
}

// toOwnData checks an offset into the module's own segment index ls, at pos in the function. A DGROUP segment (_DATA,
// CONST, _BSS) is checked now; a far one once its selector is known.
func (c *compare16) toOwnData(pos, ls, addend, got int) string {
	s := c.obj.Segments[ls]
	if s.Code {
		return c.ownCode(ls, addend, got)
	}
	if farClass(s) {
		c.farUses = append(c.farUses, farUse{pos, ls, addend, got})
		return ""
	}
	if c.img.AutoData == 0 {
		return "the program has no automatic data segment"
	}
	return c.ownSegment(ls, c.img.AutoData, addend, got)
}

// ownCode checks an offset into the code of the function itself, as a switch's jump table and its entries hold: the
// program must name the same distance from the function's start. An offset into anything else of the module's code is
// refused.
func (c *compare16) ownCode(ls, addend, got int) string {
	in := addend - int(c.code.Offset)
	if ls != c.code.Segment || in < 0 || in >= len(c.code.Bytes) {
		return "an offset into the module's code outside the function: not checked by the 16-bit gate yet"
	}
	if want := c.off + in; got != want {
		return fmt.Sprintf("an offset into the function's own code: expected %04x, the program has %04x", want, got)
	}
	c.resolved++
	return ""
}

// selectorOf checks a segment fixup to the module's own far segment ls at site of program segment seg: the loader must
// write the selector of one data segment there, not DGROUP's, and every selector of ls must name the same one.
func (c *compare16) selectorOf(ls, seg, site int) string {
	s := c.obj.Segments[ls]
	r, ok := c.img.Segments[seg-1].Relocs[uint16(site)] //nolint:gosec // G115: inside a 64 KiB segment
	if !farClass(s) {
		return c.selectorOfDGROUP(s, r)
	}
	switch {
	case !ok || r.Source != ne.SourceSegment || r.Kind != ne.TargetInternal:
		return fmt.Sprintf("the selector of the module's far segment %s: the program has no segment relocation here", s.Name)
	case int(r.Segment) == c.img.AutoData || int(r.Segment) > len(c.img.Segments) || c.img.Segments[r.Segment-1].Code:
		return fmt.Sprintf("the module's far segment %s would be segment %d, which is DGROUP or code", s.Name, r.Segment)
	}
	if prev, ok := c.farSeg[ls]; ok && prev != int(r.Segment) {
		return fmt.Sprintf("the module's far segment %s is segment %d by one selector and %d by another", s.Name, prev, r.Segment)
	}
	if c.farSeg == nil {
		c.farSeg = map[int]int{}
	}
	c.farSeg[ls] = int(r.Segment)
	c.resolved++
	return ""
}

// selectorOfDGROUP checks a segment fixup to the module's own _DATA, CONST or _BSS, which the linker puts in DGROUP: the
// loader must write the automatic data segment's selector there. An interrupt function loads DS this way.
func (c *compare16) selectorOfDGROUP(s *object.Segment, r ne.Reloc) string {
	if s.Code {
		return fmt.Sprintf("the segment of the module's %s: not checked by the 16-bit gate yet", s.Name)
	}
	// r is the zero Reloc when the program relocates nothing at the site, which is not a segment relocation.
	if r.Source != ne.SourceSegment || r.Kind != ne.TargetInternal || int(r.Segment) != c.img.AutoData {
		return fmt.Sprintf("the module's %s is in DGROUP, the program does not load DGROUP's selector here", s.Name)
	}
	c.resolved++
	return ""
}

// ownSegment checks an offset into the module's own data segment ls, which the program places at got in segment ps.
func (c *compare16) ownSegment(ls, ps, addend, got int) string {
	s := c.obj.Segments[ls]
	dg := ps
	if addend < len(s.Data) {
		end := c.itemEnd(ls, addend)
		n := end - addend
		have, err := c.img.Bytes(dg, got, n)
		if err != nil {
			return fmt.Sprintf("the module's data at %d:%04x runs past the segment", dg, got)
		}
		for k := 0; k < n; k++ {
			if s.Mask[addend+k] {
				continue
			}
			if s.Data[addend+k] != have[k] {
				return fmt.Sprintf("the module's data byte %d is %02x, DGROUP %04x has %02x", k, s.Data[addend+k], got+k, have[k])
			}
		}
		for _, fx := range s.Fixups {
			if int(fx.Offset) < addend || int(fx.Offset) >= end {
				continue
			}
			pos := got + int(fx.Offset) - addend
			if fx.Symbol == "" && fx.TargetSegment > 0 && fx.Kind == object.FixupSegment {
				if why := c.selectorOf(fx.TargetSegment-1, dg, pos); why != "" {
					return "in the module's data: " + why
				}
				continue
			}
			if fx.Symbol == "" {
				return "a fixup inside the module's data that the 16-bit gate cannot check yet"
			}
			a, ok := c.lookup(fx.Symbol)
			if !ok {
				c.msk += fx.Width
				continue
			}
			cp := fx
			cp.Offset = 0
			if why := c.toPublic(cp, dg, pos, int(binary.LittleEndian.Uint16(s.Data[fx.Offset:])), int(binary.LittleEndian.Uint16(
				have[int(fx.Offset)-addend:])), int(a>>16), int(a&0xffff), notThroughDS); why != "" {
				return "in the module's data: " + why
			}
		}
		c.dataBytes += n
		return ""
	}
	base := (got - addend) & 0xffff // a displacement below the segment's start wraps at 64 KiB
	if prev, ok := c.bssBase[ls]; ok && prev != base {
		return fmt.Sprintf("the module's %s starts at %d:%04x by one use and %04x by another", s.Name, dg, prev, base)
	}
	c.bssBase[ls] = base
	for name, a := range c.syms {
		if int(a>>16) == dg && int(a&0xffff) == got {
			return fmt.Sprintf("a static of the module, but %d:%04x is the public %s", dg, got, name)
		}
	}
	c.selfSegment++
	return ""
}

// notThroughDS marks a fixup that is not a memory operand addressed through DS.
const notThroughDS = -1

// dsAt returns, for a fixup field's offset, the segment DS holds there when the field is a DS-relative operand.
func (c *compare16) dsAt(target []byte, ds map[int]bool) func(int) int {
	segs := c.dsSegments(target)
	starts := make([]int, 0, len(segs))
	for pc := range segs {
		starts = append(starts, pc)
	}
	sort.Ints(starts)
	return func(field int) int {
		if !ds[field] {
			return notThroughDS
		}
		i := sort.SearchInts(starts, field+1) - 1
		if i < 0 {
			return dsUnknown
		}
		return segs[starts[i]]
	}
}

// wrongDS says why a DS-relative access to name, in segment ts, fails.
func (c *compare16) wrongDS(name string, ts, holds int) string {
	what := fmt.Sprintf("segment %d", holds)
	switch holds {
	case dsUnknown:
		what = "a value the gate cannot follow"
	case c.img.AutoData:
		what = fmt.Sprintf("DGROUP (segment %d)", holds)
	}
	return fmt.Sprintf("%s is in segment %d, but this access goes through DS, which holds %s", name, ts, what)
}

// dsRelative marks the start of each fixup field that is a memory operand addressed through DS: no segment override, and
// no BP base (which defaults to SS). Fields of immediates and of other operands are false.
func dsRelative(code []byte) map[int]bool {
	out := map[int]bool{}
	for pc := 0; pc < len(code); {
		in, err := x86asm.Decode(code[pc:], 16)
		if err != nil || in.Len == 0 {
			break
		}
		for _, a := range in.Args {
			m, ok := a.(x86asm.Mem)
			if !ok {
				continue
			}
			if m.Segment == 0 && m.Base != x86asm.BP && in.PCRelOff == 0 {
				// The displacement is the last 2 bytes of the operand before any immediate.
				out[pc+dispOffset(in)] = true
			}
		}
		pc += in.Len
	}
	return out
}

// dispOffset is where a 16-bit memory operand's 2-byte displacement starts in the instruction: it is the last field but an
// immediate, so it ends where the immediate (if any) begins.
func dispOffset(in x86asm.Inst) int {
	n := in.Len - 2
	for _, a := range in.Args {
		if _, ok := a.(x86asm.Imm); ok {
			n -= immediateWidth(in)
		}
	}
	return n
}

// immediateWidth is the size of the immediate of an instruction with a memory operand in 16-bit code: one byte for a byte
// operation and for the sign-extended forms (83, 6b, c1 shifts), else two.
func immediateWidth(in x86asm.Inst) int {
	op := in.Opcode >> 24
	if in.MemBytes == 1 || op == 0x83 || op == 0x6b || op == 0xc1 {
		return 1
	}
	return 2
}

// trailingNops reports whether everything after size in the object's function is nop padding with no fixup.
func trailingNops(f object.Function, size int) bool {
	for i := size; i < len(f.Bytes); i++ {
		if f.Bytes[i] != 0x90 || f.Mask[i] {
			return false
		}
	}
	return true
}

// distance measures how far the object's function is from the target.
func (c *compare16) distance(f object.Function, target []byte, size int) Distance {
	code, covered := c.compared(f, size)
	return measureWith(code, covered, target, c.relocated(target), nil, 16, c.wrongReferences(f, target))
}

// compared is the object's code as it is set beside the target, and which of its bytes a fixup writes. A far call that the
// linker would make near, because its target is in this segment, is rewritten first, so that it does not count as a
// difference.
func (c *compare16) compared(f object.Function, size int) (code []byte, covered []bool) {
	if len(f.Bytes) > size && trailingNops(f, size) {
		f.Bytes, f.Mask = f.Bytes[:size], f.Mask[:size]
	}
	code = append([]byte(nil), f.Bytes...)
	covered = make([]bool, len(code))
	for _, fx := range f.Fixups {
		at := int(fx.Offset)
		for k := 0; k < fx.Width && at+k < len(covered); k++ {
			covered[at+k] = true
		}
		a, ok := c.lookup(fx.Symbol)
		if ok && int(a>>16) == c.seg && fx.Kind == object.FixupPointer && at >= 1 && at+4 <= len(code) && code[at-1] == 0x9a {
			copy(code[at-1:], []byte{0x90, 0x0e, 0xe8})
			covered[at], covered[at+1] = false, false
		}
	}
	return code, covered
}

// relocated marks the bytes of the target that the loader writes.
func (c *compare16) relocated(target []byte) []bool {
	relocated := make([]bool, len(target))
	for i := range target {
		if _, ok := c.img.Segments[c.seg-1].Relocs[uint16(c.off+i)]; ok { //nolint:gosec // G115: inside a 64 KiB segment
			for k := 0; k < 2 && i+k < len(relocated); k++ {
				relocated[i+k] = true
			}
		}
	}
	return relocated
}

// wrongReferences counts, for the score only, the fixups of an instruction that the gate's own check of a fixup refuses
// where the aligned instruction stands in the program. It decides no verdict.
func (c *compare16) wrongReferences(f object.Function, target []byte) referenceCheck {
	return func(candPos, targetPos, n int) (wrong int) {
		for _, fx := range f.Fixups {
			at := int(fx.Offset)
			if at < candPos || at >= candPos+n || at+fx.Width > len(f.Bytes) || fx.Symbol == "" {
				continue
			}
			// The check reads the program at the fixup's own offset, so it is given the program shifted to match.
			shift := targetPos - candPos
			if at+shift < 0 || at+shift+fx.Width > len(target) {
				continue
			}
			shifted := make([]byte, max(len(f.Bytes), len(target))+fx.Width)
			for i := range shifted {
				if i+shift >= 0 && i+shift < len(target) {
					shifted[i] = target[i+shift]
				}
			}
			trial := *c
			trial.off, trial.farSeg, trial.bssBase, trial.farUses = c.off+shift, map[int]int{}, map[int]int{}, nil
			var why string
			if nearCall(fx, f.Bytes, shifted) {
				why = trial.translatedCall(fx, f.Bytes, shifted)
			} else {
				why = trial.fixup(fx, f.Bytes, shifted, notThroughDS)
			}
			if why != "" {
				wrong++
			}
		}
		return wrong
	}
}

// Segmented reports whether the target is a 16-bit program, whose functions have segment:offset addresses.
func Segmented(target string) bool { return isNE(target) }
