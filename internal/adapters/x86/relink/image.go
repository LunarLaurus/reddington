package relink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"

	"reddington/internal/adapters/x86/pe"
)

// Target is the original program.
type Target struct {
	img  *pe.Image
	data []byte
	// relocs are the addresses of every absolute address in the image, in order.
	relocs []uint32
	// imports are the imported names in the order of their slots.
	imports []string
	// thunk maps the address of an import jump to the name it goes to.
	thunk map[uint32]string
}

// NewTarget reads the original program.
func NewTarget(data []byte, c Config) (*Target, error) {
	img, err := pe.Parse(data)
	if err != nil {
		return nil, err
	}
	t := &Target{img: img, data: data, thunk: map[uint32]string{}}
	if t.relocs, err = relocations(img); err != nil {
		return nil, err
	}
	slots, err := img.Imports()
	if err != nil {
		return nil, err
	}
	name := func(full string) string {
		_, n, found := strings.Cut(full, "!")
		if !found {
			n = full
		}
		if other, ok := c.ImportNames[n]; ok {
			return other
		}
		return n
	}
	order := make([]uint32, 0, len(slots))
	for a := range slots {
		order = append(order, a)
	}
	slices.Sort(order)
	for _, a := range order {
		t.imports = append(t.imports, name(slots[a]))
	}
	for a := c.Thunks.Start; a+6 <= c.Thunks.End; a += 6 {
		b := t.read(a, 6)
		if b[0] != 0xff || b[1] != 0x25 {
			continue
		}
		full, ok := slots[binary.LittleEndian.Uint32(b[2:])]
		if !ok {
			return nil, fmt.Errorf("the jump at 0x%08x goes to no import slot", a)
		}
		t.thunk[a] = name(full)
	}
	return t, nil
}

// read gives the bytes at an address; memory behind the end of the file reads as zeros.
func (t *Target) read(a uint32, n int) []byte {
	out := make([]byte, n)
	for _, s := range t.img.Sections {
		size := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < size {
			size = s.VirtualSize
		}
		if a < s.VA || a-s.VA >= size {
			continue
		}
		have := min(n, int(size-(a-s.VA)))
		if b, err := t.img.ReadAt(a, have); err == nil {
			copy(out, b)
		}
		break
	}
	return out
}

func (t *Target) u32(a uint32) uint32 { return binary.LittleEndian.Uint32(t.read(a, 4)) }

func (t *Target) relocsIn(lo, hi uint32) []uint32 {
	i, _ := slices.BinarySearch(t.relocs, lo)
	j, _ := slices.BinarySearch(t.relocs, hi)
	return t.relocs[i:j]
}

func relocations(img *pe.Image) ([]uint32, error) {
	var out []uint32
	if img.RelocRVA == 0 {
		return nil, errors.New("the program has no relocation table: its addresses cannot be told from its numbers")
	}
	for at := uint32(0); at+8 <= img.RelocSize; {
		head, err := img.ReadAt(img.Base+img.RelocRVA+at, 8)
		if err != nil {
			return nil, err
		}
		page, size := binary.LittleEndian.Uint32(head), binary.LittleEndian.Uint32(head[4:])
		if size == 0 {
			break
		}
		if size < 8 || size > img.RelocSize-at {
			return nil, fmt.Errorf("relocation block at %d has the size %d", at, size)
		}
		entries, err := img.ReadAt(img.Base+img.RelocRVA+at+8, int(size-8))
		if err != nil {
			return nil, err
		}
		for i := 0; i+2 <= len(entries); i += 2 {
			e := binary.LittleEndian.Uint16(entries[i:])
			if e>>12 == 3 { // a 32-bit address
				out = append(out, img.Base+page+uint32(e&0xfff))
			}
		}
		at += size
	}
	slices.Sort(out)
	return out, nil
}

// resourceRoot is the .rsrc section.
func (t *Target) resourceRoot() (pe.Section, bool) {
	for _, s := range t.img.Sections {
		if s.Name == ".rsrc" {
			return s, true
		}
	}
	return pe.Section{}, false
}

type resource struct {
	kind, name []byte // as a .res file writes them
	language   uint16
	data       []byte
}

const maxResources = 1 << 14

// resources walks the resource tree of the image: type, name, language.
func (t *Target) resources() ([]resource, error) {
	root, ok := t.resourceRoot()
	if !ok {
		return nil, nil
	}
	le := binary.LittleEndian
	at := func(off uint32, n int) ([]byte, error) { return t.img.ReadAt(root.VA+off, n) }
	var out []resource
	var walk func(off uint32, path [][]byte) error
	walk = func(off uint32, path [][]byte) error {
		head, err := at(off, 16)
		if err != nil {
			return err
		}
		count := int(le.Uint16(head[12:])) + int(le.Uint16(head[14:]))
		for i := 0; i < count; i++ {
			e, err := at(off+16+uint32(8*i), 8) //nolint:gosec // G115: at most 131,070 entries
			if err != nil {
				return err
			}
			id, child := le.Uint32(e), le.Uint32(e[4:])
			var key []byte
			if id&0x80000000 != 0 {
				n, err := at(id&0x7fffffff, 2)
				if err != nil {
					return err
				}
				text, err := at(id&0x7fffffff+2, int(le.Uint16(n))*2)
				if err != nil {
					return err
				}
				key = append(append([]byte(nil), text...), 0, 0)
			} else {
				key = le.AppendUint16([]byte{0xff, 0xff}, uint16(id&0xffff))
			}
			if (child&0x80000000 != 0) != (len(path) < 2) {
				return errors.New("the resource tree is not type, name, language")
			}
			if child&0x80000000 != 0 {
				if err := walk(child&0x7fffffff, append(slices.Clone(path), key)); err != nil {
					return err
				}
				continue
			}
			entry, err := at(child, 16)
			if err != nil {
				return err
			}
			data, err := t.img.ReadAt(t.img.Base+le.Uint32(entry), int(le.Uint32(entry[4:])))
			if err != nil {
				return err
			}
			if len(out) >= maxResources {
				return errors.New("too many resources")
			}
			out = append(out, resource{kind: path[0], name: path[1], language: uint16(id & 0xffff), data: data})
		}
		return nil
	}
	if err := walk(0, nil); err != nil {
		return nil, fmt.Errorf("resources: %w", err)
	}
	return out, nil
}

// resFile writes resources as a 32-bit .res file, which begins with one empty entry.
func resFile(list []resource) []byte {
	le := binary.LittleEndian
	pad := func(b []byte) []byte {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	out := []byte{0, 0, 0, 0, 0x20, 0, 0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0}
	out = append(out, make([]byte, 16)...)
	for _, r := range list {
		names := pad(append(append([]byte(nil), r.kind...), r.name...))
		out = le.AppendUint32(out, uint32(len(r.data)))   //nolint:gosec // G115: a resource of one image
		out = le.AppendUint32(out, uint32(24+len(names))) //nolint:gosec // G115: two short names
		out = append(out, names...)
		out = le.AppendUint32(out, 0)      // data version
		out = le.AppendUint16(out, 0x1030) // moveable, pure, discardable
		out = le.AppendUint16(out, r.language)
		out = le.AppendUint64(out, 0) // version and characteristics
		out = pad(append(out, r.data...))
	}
	return out
}

// namedText is the text of a .res name, for tests and messages.
func namedText(b []byte) string {
	if len(b) == 4 && b[0] == 0xff && b[1] == 0xff {
		return fmt.Sprintf("#%d", binary.LittleEndian.Uint16(b[2:]))
	}
	var u []uint16
	for i := 0; i+2 <= len(b)-2; i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

type stamp struct {
	at    int
	bytes []byte
}

// stamps are the bytes that no link can give, because they are the time of the link or were set by a later tool.
func stamps(d []byte, c Config) ([]stamp, error) {
	le := binary.LittleEndian
	img, err := pe.Parse(d)
	if err != nil {
		return nil, fmt.Errorf("the linked file: %w", err)
	}
	head := int(le.Uint32(d[0x3c:]))
	if head+76 > len(d) {
		return nil, errors.New("the linked file has a short header")
	}
	out := []stamp{{head + 8, le.AppendUint32(nil, c.LinkTime)}, {head + 72, []byte{4, 0, 0, 0}}}
	for _, s := range img.Sections {
		if s.Name != ".rsrc" {
			continue
		}
		root := int(s.RawOffset)
		todo := []int{root}
		for seen := 0; len(todo) > 0 && seen < maxResources; seen++ {
			o := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if o < 0 || o+16 > len(d) {
				return nil, errors.New("the linked file has a resource folder outside it")
			}
			out = append(out, stamp{o + 4, le.AppendUint32(nil, c.ResourceTime)})
			for i := 0; i < int(le.Uint16(d[o+12:]))+int(le.Uint16(d[o+14:])); i++ {
				if o+24+8*i > len(d) {
					return nil, errors.New("the linked file has a resource folder outside it")
				}
				if e := le.Uint32(d[o+20+8*i:]); e&0x80000000 != 0 {
					todo = append(todo, root+int(e&0x7fffffff))
				}
			}
		}
	}
	return out, nil
}
