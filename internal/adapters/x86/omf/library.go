package omf

import "fmt"

// Module is one object module of a library: the name its header record gives (the source file, or for an import the
// internal name) and its bytes from that header record to its end record, which Parse reads as an object.
type Module struct {
	Name string
	Data []byte
}

// maxModules caps how many modules one library may hold.
const maxModules = 1 << 16

// Modules splits an OMF library into its object modules, in the order the library holds them.
func Modules(data []byte) ([]Module, error) {
	var out []Module
	start, name := -1, ""
	err := eachLibraryRecord(data, func(typ byte, body []byte, at, end int) error {
		switch typ {
		case recTHEADR, recLHEADR:
			if start >= 0 {
				return fmt.Errorf("%w: a module header at byte %d inside the module from byte %d", ErrCorrupt, at, start)
			}
			start = at
			r := &rec{b: body, p: 0}
			if name = r.name(); r.err != nil {
				return fmt.Errorf("%w: the module header at byte %d is cut off", ErrCorrupt, at)
			}
		case recMODEND, recMODEND | 1:
			if start < 0 {
				return fmt.Errorf("%w: a module end at byte %d without its header", ErrCorrupt, at)
			}
			if len(out) >= maxModules {
				return fmt.Errorf("%w: more than %d modules", ErrCorrupt, maxModules)
			}
			out = append(out, Module{Name: name, Data: data[start:end]})
			start = -1
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if start >= 0 {
		return nil, fmt.Errorf("%w: the module from byte %d has no end record", ErrCorrupt, start)
	}
	return out, nil
}

// eachLibraryRecord walks the records of an OMF library from the first page to the library end record, calling fn with
// each record's type, its body without the checksum byte, and where the record starts and ends. Every record is framed
// and checksummed as in an object; after a module's end record the next module starts on the next page, whose size the
// library header record gives.
func eachLibraryRecord(data []byte, fn func(typ byte, body []byte, at, end int) error) error {
	if len(data) < 3 || data[0] != recLibHdr {
		return fmt.Errorf("%w: not an OMF library (no library header record)", ErrCorrupt)
	}
	page := int(data[1]) | int(data[2])<<8 + 3
	if page < 16 || page&(page-1) != 0 {
		return fmt.Errorf("%w: library page size %d is not a power of two of at least 16", ErrCorrupt, page)
	}
	for pos := page; ; {
		if pos+3 > len(data) {
			return fmt.Errorf("%w: the library ends at byte %d without its end record", ErrCorrupt, pos)
		}
		typ := data[pos]
		n := int(data[pos+1]) | int(data[pos+2])<<8
		if n < 1 || pos+3+n > len(data) {
			return fmt.Errorf("%w: record type %#x at byte %d declares %d bytes but %d remain", ErrCorrupt, typ, pos, n,
				len(data)-pos-3)
		}
		if typ == recLibEnd {
			return nil
		}
		body := data[pos+3 : pos+3+n]
		if err := checksum(typ, n, body); err != nil {
			return fmt.Errorf("%w: record type %#x at byte %d: %v", ErrCorrupt, typ, pos, err)
		}
		at := pos
		pos += 3 + n
		if err := fn(typ, body[:n-1], at, pos); err != nil {
			return err
		}
		if typ == recMODEND || typ == recMODEND|1 {
			pos = (pos + page - 1) / page * page
		}
	}
}
