package omf

import (
	"encoding/binary"
	"fmt"
)

// Import is one entry of an import library: the module that exports the function, and its ordinal, or, when the import is
// by name, the entry name.
type Import struct {
	Module  string
	Ordinal uint16
	Name    string
}

const (
	recLibEnd = 0xF1
	// maxImports caps how many entries one library may declare.
	maxImports = 1 << 16
	// comentImpdef is the COMENT class of an OMF extension record; subtype impdefSubtype is IMPDEF.
	comentImpdef  = 0xA0
	impdefSubtype = 0x01
)

// Imports reads a Microsoft import library (LIB of IMPDEF records, such as the Windows SDK's LIBW.LIB) and returns its
// entries by the name an object refers to: the internal name of each IMPDEF record. Every record is framed and
// checksummed as in an object; the library's modules sit on pages whose size the header record gives.
func Imports(data []byte) (map[string]Import, error) {
	if len(data) < 3 || data[0] != recLibHdr {
		return nil, fmt.Errorf("%w: not an OMF library (no library header record)", ErrCorrupt)
	}
	page := int(data[1]) | int(data[2])<<8 + 3
	if page < 16 || page&(page-1) != 0 {
		return nil, fmt.Errorf("%w: library page size %d is not a power of two of at least 16", ErrCorrupt, page)
	}
	out := map[string]Import{}
	for pos := page; ; {
		if pos+3 > len(data) {
			return nil, fmt.Errorf("%w: the library ends at byte %d without its end record", ErrCorrupt, pos)
		}
		typ := data[pos]
		n := int(data[pos+1]) | int(data[pos+2])<<8
		if n < 1 || pos+3+n > len(data) {
			return nil, fmt.Errorf("%w: record type %#x at byte %d declares %d bytes but %d remain", ErrCorrupt, typ, pos, n,
				len(data)-pos-3)
		}
		if typ == recLibEnd {
			return out, nil
		}
		body := data[pos+3 : pos+3+n]
		if err := checksum(typ, n, body); err != nil {
			return nil, fmt.Errorf("%w: record type %#x at byte %d: %v", ErrCorrupt, typ, pos, err)
		}
		pos += 3 + n
		switch typ {
		case recCOMENT:
			name, imp, ok, err := readImpdef(body[:n-1])
			if err != nil {
				return nil, fmt.Errorf("IMPDEF record before byte %d: %w", pos, err)
			}
			if ok {
				if len(out) >= maxImports {
					return nil, fmt.Errorf("%w: more than %d imports", ErrCorrupt, maxImports)
				}
				out[name] = imp
			}
		case recMODEND, recMODEND | 1:
			pos = (pos + page - 1) / page * page
		}
	}
}

// readImpdef reads a COMENT body; ok is false for a comment that is not IMPDEF.
func readImpdef(b []byte) (string, Import, bool, error) {
	if len(b) < 3 || b[1] != comentImpdef || b[2] != impdefSubtype {
		return "", Import{}, false, nil
	}
	r := &rec{b: b, p: 3}
	byOrdinal := r.u8() != 0
	internal := r.name()
	imp := Import{Module: r.name()}
	if byOrdinal {
		if r.p+2 > len(b) {
			r.fail()
		} else {
			imp.Ordinal = binary.LittleEndian.Uint16(b[r.p:])
			r.p += 2
		}
	} else if imp.Name = r.name(); imp.Name == "" {
		imp.Name = internal
	}
	if r.err != nil || internal == "" || imp.Module == "" {
		return "", Import{}, false, fmt.Errorf("%w: an IMPDEF record is cut off or names nothing", ErrCorrupt)
	}
	return internal, imp, true, nil
}
