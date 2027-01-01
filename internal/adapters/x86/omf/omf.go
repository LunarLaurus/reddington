// Package omf reads OMF object files as written by Borland C++ 4.x and 5.x.
//
// It understands the records a compiler emits (THEADR, COMENT, LNAMES, SEGDEF, GRPDEF, PUBDEF, EXTDEF, COMDEF, LEDATA,
// LIDATA, FIXUPP, MODEND), in their 16-bit and 32-bit forms, checks every record checksum, and builds an
// object.Object: segments with their bytes, a mask of the bytes a fixup covers, and the public symbols.
//
// Borland places each inline function and template member in a "virtual segment": a COMDEF entry whose bytes arrive in
// LEDATA records addressed by segment index 0x4000 plus the entry's external index. Those become communal segments in
// the Object. Microsoft-style COMDAT records are not supported and give a clear error.
package omf

import (
	"errors"
	"fmt"
	"math"
	"math/bits"

	"reddington/internal/adapters/x86/object"
)

// Record type numbers. The low bit of a type selects the 32-bit form where one exists.
const (
	recTHEADR  = 0x80
	recLHEADR  = 0x82
	recCOMENT  = 0x88
	recMODEND  = 0x8A
	recEXTDEF  = 0x8C
	recPUBDEF  = 0x90
	recFIXUPP  = 0x9C
	recLNAMES  = 0x96
	recSEGDEF  = 0x98
	recGRPDEF  = 0x9A
	recLEDATA  = 0xA0
	recLIDATA  = 0xA2
	recCOMDEF  = 0xB0
	recLEXTDEF = 0xB4
	recLPUBDEF = 0xB6
	recBAKPAT  = 0xB2
	recLCOMDEF = 0xB8
	recCEXTDEF = 0xBC
	recLINNUM  = 0x94
	recCOMDAT  = 0xC2
	recNBKPAT  = 0xC8
	recLibHdr  = 0xF0
)

// classLibMod is the comment class of a library-module name.
const classLibMod = 0xa3

const (
	// maxSegment caps one segment's supplied bytes so a corrupt offset cannot demand a huge allocation.
	maxSegment = 8 << 20
	// maxIterated caps one expanded LIDATA block.
	maxIterated = 1 << 20
	// maxDepth caps LIDATA nesting.
	maxDepth = 16
	// virtualBase is the first segment index Borland uses for a COMDEF virtual segment.
	virtualBase = 0x4000
)

// ErrUnsupported marks input that is valid OMF but uses a feature this reader does not handle.
var ErrUnsupported = errors.New("unsupported OMF feature")

// ErrCorrupt marks input that is not well-formed OMF.
var ErrCorrupt = errors.New("corrupt OMF object")

// rec reads the fields of one record body. A read past the end sets err and returns zero; callers check err once.
type rec struct {
	b   []byte
	p   int
	err error
}

func (r *rec) more() bool { return r.err == nil && r.p < len(r.b) }

func (r *rec) fail() {
	if r.err == nil {
		r.err = errors.New("record body ends early")
	}
}

func (r *rec) u8() byte {
	if r.err != nil || r.p >= len(r.b) {
		r.fail()
		return 0
	}
	v := r.b[r.p]
	r.p++
	return v
}

func (r *rec) uN(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		v |= uint32(r.u8()) << (8 * uint(i))
	}
	return v
}

// index reads a one- or two-byte OMF index.
func (r *rec) index() int {
	v := int(r.u8())
	if v >= 0x80 {
		v = (v&0x7f)<<8 | int(r.u8())
	}
	return v
}

// name reads a length-prefixed name.
func (r *rec) name() string {
	n := int(r.u8())
	if r.err != nil || r.p+n > len(r.b) {
		r.fail()
		return ""
	}
	s := string(r.b[r.p : r.p+n])
	r.p += n
	return s
}

func (r *rec) rest() []byte {
	if r.err != nil {
		return nil
	}
	s := r.b[r.p:]
	r.p = len(r.b)
	return s
}

// dataRec remembers the data record a following FIXUPP applies to.
type dataRec struct {
	seg  int    // index into object segments
	base uint32 // segment offset of the record's first data byte
	// src and lid are used for LIDATA: src gives each expanded byte its record offset, lid is the reverse map.
	src  []int
	lid  map[int][]int
	ldat bool
}

type parser struct {
	obj     *object.Object
	lnames  []string
	segdefs []int       // SEGDEF number (1-based, slot 0 unused) -> index in obj.Segments
	externs []string    // external number (1-based, slot 0 unused) -> name
	extSeg  map[int]int // external number -> virtual segment index in obj.Segments
	// tthreads are the target threads set by FIXUPP THREAD subrecords.
	tthreads [4]struct{ method, datum int }
	groups   []string // group number (1-based, slot 0 unused) -> name
	cur      *dataRec
	// backpatches are BAKPAT additions, applied once every data record has been read.
	backpatches []backpatch
	sawEnd      bool
}

// Parse reads one OMF object module. It never panics on malformed input: every fault is returned as an error that wraps
// ErrCorrupt or ErrUnsupported.
func Parse(data []byte) (*object.Object, error) {
	if err := checkMagic(data); err != nil {
		return nil, err
	}
	p := &parser{
		obj:     &object.Object{Format: "omf"},
		lnames:  []string{""},
		groups:  []string{""},
		segdefs: []int{-1},
		externs: []string{""},
		extSeg:  map[int]int{},
	}
	pos := 0
	for pos < len(data) && !p.sawEnd {
		if pos+3 > len(data) {
			return nil, fmt.Errorf("%w: record header at byte %d is cut off", ErrCorrupt, pos)
		}
		typ := data[pos]
		n := int(data[pos+1]) | int(data[pos+2])<<8
		if n < 1 || pos+3+n > len(data) {
			return nil, fmt.Errorf("%w: record type %#x at byte %d declares %d bytes but %d remain",
				ErrCorrupt, typ, pos, n, len(data)-pos-3)
		}
		body := data[pos+3 : pos+3+n]
		if err := checksum(typ, n, body); err != nil {
			return nil, fmt.Errorf("%w: record type %#x at byte %d: %v", ErrCorrupt, typ, pos, err)
		}
		if err := p.record(typ, body[:n-1]); err != nil {
			return nil, fmt.Errorf("record type %#x at byte %d: %w", typ, pos, err)
		}
		pos += 3 + n
	}
	if !p.sawEnd {
		return nil, fmt.Errorf("%w: no MODEND record (the object is cut off)", ErrCorrupt)
	}
	if err := p.backpatch(); err != nil {
		return nil, err
	}
	p.obj.Externs = p.externs[1:]
	return p.obj, nil
}

func checkMagic(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("%w: the file is empty", ErrCorrupt)
	}
	switch {
	case data[0] == recTHEADR || data[0] == recLHEADR:
		return nil
	case data[0] == recLibHdr:
		return fmt.Errorf("%w: this is an OMF library, not a single object", ErrUnsupported)
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return fmt.Errorf("%w: this is an executable, not an object", ErrCorrupt)
	case len(data) >= 2 && data[0] == 0x4c && data[1] == 0x01:
		return fmt.Errorf("%w: this is a COFF object, not OMF", ErrCorrupt)
	}
	return fmt.Errorf("%w: first record type is %#x, not THEADR", ErrCorrupt, data[0])
}

// checksum verifies a record. A checksum byte of zero means the writer did not compute one and is accepted, as the OMF
// specification allows. A library-module comment (COMENT, class 0xa3) is not checked: it carries only the module's name,
// which the gate does not read, and Borland's librarian writes it in CW32.LIB with a stored checksum that is neither zero
// nor correct. Every other record, including the other comments, is checked.
func checksum(typ byte, n int, body []byte) error {
	if body[n-1] == 0 || (typ == recCOMENT && n >= 3 && body[1] == classLibMod) {
		return nil
	}
	sum := int(typ) + (n & 0xff) + (n >> 8)
	for _, b := range body {
		sum += int(b)
	}
	if sum&0xff != 0 {
		return fmt.Errorf("checksum is wrong (bytes sum to %#x, want 0)", sum&0xff)
	}
	return nil
}

func (p *parser) record(typ byte, b []byte) error {
	big := typ&1 == 1
	r := &rec{b: b}
	switch typ &^ 1 {
	case recGRPDEF &^ 1:
		// Only the name is needed: a fixup can target the group, as "mov ax,DGROUP" does.
		name := ""
		if i := r.index(); i >= 1 && i < len(p.lnames) {
			name = p.lnames[i]
		}
		p.groups = append(p.groups, name)
		return r.err
	case recTHEADR &^ 1, recCOMENT &^ 1:
		// THEADR/LHEADR and COMENT carry nothing the gate needs. The record framing was already checked.
		return nil
	case recLNAMES &^ 1:
		for r.more() {
			p.lnames = append(p.lnames, r.name())
		}
	case recSEGDEF &^ 1:
		p.segdef(r, big)
	case recEXTDEF &^ 1, recLEXTDEF &^ 1:
		for r.more() {
			p.externs = append(p.externs, r.name())
			r.index()
		}
	case recCOMDEF:
		p.comdef(r)
	case recPUBDEF &^ 1, recLPUBDEF &^ 1:
		p.pubdef(r, big, typ&^1 == recLPUBDEF&^1)
	case recLEDATA &^ 1:
		p.ledata(r, big)
	case recLIDATA &^ 1:
		p.lidata(r, big)
	case recLINNUM &^ 1:
		p.linnum(r, big)
		return nil // a line table only guides a search: one that cannot be read is left out, not an error
	case recFIXUPP &^ 1:
		p.fixupp(r, big)
	case recMODEND &^ 1:
		p.sawEnd = true
		return nil
	case recCOMDAT &^ 1:
		return fmt.Errorf("%w: COMDAT records (Microsoft-style communal data)", ErrUnsupported)
	case recBAKPAT &^ 1:
		p.bakpat(r, big)
	case recLCOMDEF &^ 1, recCEXTDEF &^ 1, recNBKPAT &^ 1:
		// These renumber externals or patch data after the fact, so skipping them would give wrong bytes.
		return fmt.Errorf("%w: record type %#x", ErrUnsupported, typ)
	default:
		// Unknown record kinds (debug and similar) are skipped.
		return nil
	}
	if r.err != nil {
		if errors.Is(r.err, ErrUnsupported) || errors.Is(r.err, ErrCorrupt) {
			return r.err
		}
		return fmt.Errorf("%w: %v", ErrCorrupt, r.err)
	}
	return nil
}

// linnum reads the line numbers of a segment: the group and the segment they belong to, then pairs of a line and the
// offset its code begins at. Line 0 marks the end of a function's code and names no line.
func (p *parser) linnum(r *rec, big bool) {
	r.index() // group
	seg := r.index()
	if r.err != nil || seg < 1 || seg >= len(p.segdefs) || p.segdefs[seg] < 0 {
		return
	}
	s := p.obj.Segments[p.segdefs[seg]]
	width := 2
	if big {
		width = 4
	}
	for r.more() {
		line, offset := r.uN(2), r.uN(width)
		if r.err != nil {
			return
		}
		if line > 0 {
			s.Lines = append(s.Lines, object.Line{Offset: offset, Line: int(line)})
		}
	}
}

func (p *parser) lname(i int) string {
	if i < 1 || i >= len(p.lnames) {
		return fmt.Sprintf("?lname%d", i)
	}
	return p.lnames[i]
}

func (p *parser) segdef(r *rec, big bool) {
	attr := r.u8()
	if attr>>5 == 0 { // absolute segment: frame number and offset follow
		r.uN(3)
	}
	var length uint32
	if big {
		length = r.uN(4)
	} else {
		length = r.uN(2)
		if attr&2 != 0 && length == 0 { // the B bit with a zero length means 64 KiB
			length = 1 << 16
		}
	}
	name := p.lname(r.index())
	class := p.lname(r.index())
	r.index() // overlay name
	if r.err != nil {
		return
	}
	p.obj.Segments = append(p.obj.Segments, &object.Segment{
		Name:   name,
		Class:  class,
		Code:   name == "_TEXT" || hasSuffixFold(class, "CODE"),
		Use32:  attr&1 != 0, // the P bit of the segment attributes
		Length: length,
	})
	p.segdefs = append(p.segdefs, len(p.obj.Segments)-1)
}

func hasSuffixFold(s, suffix string) bool {
	if len(s) < len(suffix) {
		return false
	}
	t := s[len(s)-len(suffix):]
	for i := 0; i < len(t); i++ {
		a, b := t[i], suffix[i]
		if a >= 'a' && a <= 'z' {
			a -= 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

// comdefLen reads a COMDEF length: a byte up to 0x80, or a 0x81/0x84/0x88 marker followed by 2, 3 or 4 bytes.
func comdefLen(r *rec) uint32 {
	x := r.u8()
	switch {
	case x <= 0x80:
		return uint32(x)
	case x == 0x81:
		return r.uN(2)
	case x == 0x84:
		return r.uN(3)
	case x == 0x88:
		return r.uN(4)
	}
	r.err = fmt.Errorf("COMDEF length marker %#x is not valid", x)
	return 0
}

func (p *parser) comdef(r *rec) {
	for r.more() {
		name := r.name()
		r.index() // type index
		kind := r.u8()
		var length uint32
		if kind == 0x61 { // far: element count times element size, saturating at the largest 32-bit length
			hi, lo := bits.Mul32(comdefLen(r), comdefLen(r))
			if hi != 0 {
				lo = math.MaxUint32
			}
			length = lo
		} else { // near (0x62), or the Borland form where the data type is the SEGDEF index the linker places it in
			length = comdefLen(r)
		}
		if r.err != nil {
			return
		}
		p.externs = append(p.externs, name)
		comm := &object.Segment{Name: name, Communal: true, Length: length}
		if place := int(kind); place >= 1 && place < 0x60 && place < len(p.segdefs) { // Borland: the SEGDEF the linker places it in
			home := p.obj.Segments[p.segdefs[place]]
			comm.Class, comm.Code = home.Class, home.Code
		}
		p.obj.Segments = append(p.obj.Segments, comm)
		p.extSeg[len(p.externs)-1] = len(p.obj.Segments) - 1
	}
}

// segment resolves an OMF segment index, which may name a SEGDEF or a Borland virtual segment.
func (p *parser) segment(i int) (int, error) {
	if i >= virtualBase {
		s, ok := p.extSeg[i-virtualBase]
		if !ok {
			return 0, fmt.Errorf("%w: virtual segment index %#x names no COMDEF entry", ErrCorrupt, i)
		}
		return s, nil
	}
	if i < 1 || i >= len(p.segdefs) {
		return 0, fmt.Errorf("%w: segment index %d is not defined", ErrCorrupt, i)
	}
	return p.segdefs[i], nil
}

func (p *parser) pubdef(r *rec, big, local bool) {
	r.index() // base group
	segIdx := r.index()
	if segIdx == 0 {
		r.uN(2) // base frame of an absolute symbol
	}
	seg := -1
	if segIdx != 0 && r.err == nil {
		s, err := p.segment(segIdx)
		if err != nil {
			r.err = err
			return
		}
		seg = s
	}
	width := 2
	if big {
		width = 4
	}
	for r.more() {
		name := r.name()
		off := r.uN(width)
		r.index() // type index
		if r.err != nil {
			return
		}
		if seg >= 0 { // absolute symbols are not code in a segment
			p.obj.Publics = append(p.obj.Publics, object.Public{Name: name, Segment: seg, Offset: off, Local: local})
		}
	}
}

// put writes chunk into a segment at off, growing its data and mask.
func (p *parser) put(seg int, off uint32, chunk []byte) error {
	s := p.obj.Segments[seg]
	end := uint64(off) + uint64(len(chunk))
	if end > maxSegment {
		return fmt.Errorf("%w: data reaches %d bytes into segment %q (limit %d)", ErrUnsupported, end, s.Name, maxSegment)
	}
	if int(end) > len(s.Data) {
		s.Data = append(s.Data, make([]byte, int(end)-len(s.Data))...)
		s.Mask = append(s.Mask, make([]bool, int(end)-len(s.Mask))...)
	}
	copy(s.Data[off:], chunk)
	return nil
}

func (p *parser) ledata(r *rec, big bool) {
	segIdx := r.index()
	width := 2
	if big {
		width = 4
	}
	off := r.uN(width)
	data := r.rest()
	if r.err != nil {
		return
	}
	seg, err := p.segment(segIdx)
	if err == nil {
		err = p.put(seg, off, data)
	}
	if err != nil {
		r.err = err
		return
	}
	p.cur = &dataRec{seg: seg, base: off}
}

func (p *parser) lidata(r *rec, big bool) {
	segIdx := r.index()
	width := 2
	if big {
		width = 4
	}
	off := r.uN(width)
	start := r.p
	var data []byte
	var src []int
	for r.more() {
		d, s := iterBlock(r, width, start, 0)
		if r.err != nil {
			return
		}
		data = append(data, d...)
		src = append(src, s...)
		if len(data) > maxIterated {
			r.err = fmt.Errorf("%w: iterated data expands past %d bytes", ErrUnsupported, maxIterated)
			return
		}
	}
	seg, err := p.segment(segIdx)
	if err == nil {
		err = p.put(seg, off, data)
	}
	if err != nil {
		r.err = err
		return
	}
	p.cur = &dataRec{seg: seg, base: off, src: src, ldat: true}
}

// iterBlock expands one LIDATA block. It returns the bytes and, for each, its offset inside the record's data field,
// which is how a following FIXUPP addresses them.
func iterBlock(r *rec, width, start, depth int) ([]byte, []int) {
	if depth > maxDepth {
		r.err = fmt.Errorf("%w: iterated data nests deeper than %d", ErrUnsupported, maxDepth)
		return nil, nil
	}
	rep := r.uN(width)
	count := int(r.uN(2))
	var data []byte
	var src []int
	if count == 0 {
		n := int(r.u8())
		if r.err != nil || r.p+n > len(r.b) {
			r.fail()
			return nil, nil
		}
		for i := 0; i < n; i++ {
			data = append(data, r.b[r.p+i])
			src = append(src, r.p+i-start)
		}
		r.p += n
	} else {
		for i := 0; i < count && r.err == nil; i++ {
			d, s := iterBlock(r, width, start, depth+1)
			data = append(data, d...)
			src = append(src, s...)
			if len(data) > maxIterated {
				r.err = fmt.Errorf("%w: iterated data expands past %d bytes", ErrUnsupported, maxIterated)
			}
		}
	}
	if r.err != nil {
		return nil, nil
	}
	if rep == 0 || len(data) == 0 {
		return nil, nil
	}
	if uint64(rep)*uint64(len(data)) > maxIterated {
		r.err = fmt.Errorf("%w: iterated data expands past %d bytes", ErrUnsupported, maxIterated)
		return nil, nil
	}
	outD := make([]byte, 0, int(rep)*len(data))
	outS := make([]int, 0, int(rep)*len(data))
	for i := uint32(0); i < rep; i++ {
		outD = append(outD, data...)
		outS = append(outS, src...)
	}
	return outD, outS
}

// fixupWidth is the width in bytes of a fixup, by OMF location type.
var fixupWidth = map[int]int{0: 1, 1: 2, 2: 2, 3: 4, 4: 1, 5: 2, 9: 4, 11: 6, 13: 4}

// fixupKind is what a fixup writes, by OMF location type; the types not listed write an offset.
var fixupKind = map[int]object.FixupKind{0: object.FixupLowByte, 2: object.FixupSegment, 3: object.FixupPointer,
	4: object.FixupHighByte, 11: object.FixupPointer}

func (p *parser) fixupp(r *rec, big bool) {
	dispWidth := 2
	if big {
		dispWidth = 4
	}
	for r.more() {
		b0 := r.u8()
		if b0&0x80 == 0 { // THREAD subrecord: parsed to keep position, the gate does not need the thread values
			isFrame := b0>>6&1 == 1
			method := b0 >> 2 & 7
			datum := 0
			if !isFrame || method < 3 {
				datum = r.index()
			}
			if !isFrame {
				p.tthreads[b0&3].method, p.tthreads[b0&3].datum = int(method&3), datum
			}
			continue
		}
		loc := int(b0)<<8 | int(r.u8())
		locType := loc >> 10 & 0xf
		dataOff := loc & 0x3ff
		fd := r.u8()
		if fd&0x80 == 0 && fd>>4&7 < 3 {
			r.index() // explicit frame datum
		}
		var tMethod, tDatum int
		if fd&0x08 == 0 {
			tMethod, tDatum = int(fd&3), r.index() // explicit target
		} else {
			tMethod, tDatum = p.tthreads[fd&3].method, p.tthreads[fd&3].datum
		}
		var disp uint32
		if fd&0x04 == 0 {
			disp = r.uN(dispWidth) // target displacement
		}
		symbol := ""
		if tMethod == 2 && tDatum >= 1 && tDatum < len(p.externs) { // method 2: an external symbol
			symbol = p.externs[tDatum]
		} else if tMethod == 0 && tDatum > virtualBase && tDatum-virtualBase < len(p.externs) { // a Borland virtual segment
			symbol = p.externs[tDatum-virtualBase]
		}
		targetSegment := 0
		if tMethod == 0 && tDatum >= 1 && tDatum < len(p.segdefs) { // method 0: a segment of this module
			targetSegment = p.segdefs[tDatum] + 1
		}
		group := ""
		if tMethod == 1 && tDatum >= 1 && tDatum < len(p.groups) { // method 1: a group
			group = p.groups[tDatum]
		}
		if r.err != nil {
			return
		}
		w, ok := fixupWidth[locType]
		if !ok {
			r.err = fmt.Errorf("%w: fixup location type %d", ErrUnsupported, locType)
			return
		}
		if p.cur == nil {
			r.err = fmt.Errorf("%w: FIXUPP before any data record", ErrCorrupt)
			return
		}
		fx := object.Fixup{Width: w, Relative: loc>>14&1 == 0, Symbol: symbol, Group: group, TargetSegment: targetSegment,
			Displacement: disp, Kind: fixupKind[locType]}
		if err := p.mark(dataOff, w, fx); err != nil {
			r.err = err
			return
		}
	}
}

// mark flags the bytes a fixup covers. For LIDATA the fixup repeats with every expanded copy of its first byte.
func (p *parser) mark(dataOff, w int, fx object.Fixup) error {
	cur := p.cur
	seg := p.obj.Segments[cur.seg]
	var sites []int
	if cur.ldat {
		if cur.lid == nil {
			cur.lid = make(map[int][]int, len(cur.src))
			for i, s := range cur.src {
				cur.lid[s] = append(cur.lid[s], i)
			}
		}
		for _, i := range cur.lid[dataOff] {
			sites = append(sites, int(cur.base)+i)
		}
	} else {
		sites = []int{int(cur.base) + dataOff}
	}
	for _, site := range sites {
		if site < 0 || site > math.MaxUint32 || site+w > len(seg.Data) {
			return fmt.Errorf("%w: fixup at %#x+%d lies outside the data of segment %q", ErrCorrupt, site, w, seg.Name)
		}
		for i := 0; i < w; i++ {
			seg.Mask[site+i] = true
		}
		fx.Offset = uint32(site)
		seg.Fixups = append(seg.Fixups, fx)
	}
	return nil
}

// backpatch is one BAKPAT entry: value is added to the width bytes at off in segment seg.
type backpatch struct {
	seg, width int
	off, value uint32
}

// bakpat reads a BAKPAT record, which Microsoft's compiler writes without optimisation to fill in forward references:
// a segment index, a location type (0 a byte, 1 a word, 2 a doubleword), then pairs of an offset and the value to add
// there. Offsets and values are 2 bytes, or 4 in the 32-bit form.
func (p *parser) bakpat(r *rec, big bool) {
	segIdx := r.index()
	kind := r.u8()
	if r.err != nil {
		return
	}
	if kind > 2 {
		r.err = fmt.Errorf("%w: BAKPAT location type %d", ErrUnsupported, kind)
		return
	}
	seg, err := p.segment(segIdx)
	if err != nil {
		r.err = err
		return
	}
	field := 2
	if big {
		field = 4
	}
	for r.more() {
		off, value := r.uN(field), r.uN(field)
		if r.err != nil {
			return
		}
		p.backpatches = append(p.backpatches, backpatch{seg: seg, width: 1 << kind, off: off, value: value})
	}
}

// backpatch applies the BAKPAT additions to the segments' data.
func (p *parser) backpatch() error {
	for _, b := range p.backpatches {
		data := p.obj.Segments[b.seg].Data
		start := int(b.off)
		if start < 0 || start+b.width > len(data) {
			return fmt.Errorf("%w: a BAKPAT reaches past the data of segment %q", ErrCorrupt, p.obj.Segments[b.seg].Name)
		}
		var v uint32
		for i := b.width - 1; i >= 0; i-- {
			v = v<<8 | uint32(data[start+i])
		}
		v += b.value
		for i := 0; i < b.width; i++ {
			data[start+i] = byte(v >> (8 * i) & 0xff)
		}
	}
	return nil
}
