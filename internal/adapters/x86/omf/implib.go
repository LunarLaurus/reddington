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
	out := map[string]Import{}
	err := eachLibraryRecord(data, func(typ byte, body []byte, _, end int) error {
		if typ != recCOMENT {
			return nil
		}
		name, imp, ok, err := readImpdef(body)
		if err != nil {
			return fmt.Errorf("IMPDEF record before byte %d: %w", end, err)
		}
		if ok {
			if len(out) >= maxImports {
				return fmt.Errorf("%w: more than %d imports", ErrCorrupt, maxImports)
			}
			out[name] = imp
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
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
