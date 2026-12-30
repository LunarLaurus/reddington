package gate

import (
	"fmt"
	"slices"
)

// Suggestions collects, for names the symbol map does not hold, the address the target's own bytes imply for each. A
// suggestion never resolves anything: a verdict is the same with or without the collector. A person adds the entry to
// the symbol file after checking that the address is the routine or object the name means.
type Suggestions struct {
	// Derive is set by a run that writes a symbol file and judges no function: the collector then also takes the names
	// the program itself places (imports, thunks, absolute symbols), and a direct call into the file whose callee is not
	// known counts as one more unknown name. A verdict of a run that sets it is not an acceptance.
	Derive bool

	addr     map[string]uint32
	conflict map[string]bool
}

// add records that the target has address where the object names name. A name seen at two addresses is dropped: at
// least one of the two references is wrong, and the gate cannot tell which.
func (s *Suggestions) add(name string, address uint32) {
	if s == nil || name == "" {
		return
	}
	if s.addr == nil {
		s.addr, s.conflict = map[string]uint32{}, map[string]bool{}
	}
	if old, ok := s.addr[name]; ok && old != address {
		s.conflict[name] = true
	}
	s.addr[name] = address
}

// placed records, for a name the program itself places, its address, when the run writes a symbol file.
func (s *Suggestions) placed(name string, address uint32) {
	if s != nil && s.Derive {
		s.add(name, address)
	}
}

// deriving reports whether the run writes a symbol file.
func (s *Suggestions) deriving() bool { return s != nil && s.Derive }

// Found returns the address of each name seen at one place, and the names seen at two, sorted.
func (s *Suggestions) Found() (addresses map[string]uint32, conflicts []string) {
	addresses = map[string]uint32{}
	if s == nil {
		return addresses, nil
	}
	for name, address := range s.addr {
		if s.conflict[name] {
			conflicts = append(conflicts, name)
			continue
		}
		addresses[name] = address
	}
	slices.Sort(conflicts)
	return addresses, conflicts
}

// Each calls f, in name order, for every name the references give one address for. It is a read: nothing is resolved.
func (s *Suggestions) Each(f func(name string, address uint32)) {
	if s == nil {
		return
	}
	names := make([]string, 0, len(s.addr))
	for name := range s.addr {
		if !s.conflict[name] {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		f(name, s.addr[name])
	}
}

// Lines returns one line for each name, in name order: the address, or that the references disagree.
func (s *Suggestions) Lines() []string {
	if s == nil {
		return nil
	}
	names := make([]string, 0, len(s.addr))
	for name := range s.addr {
		names = append(names, name)
	}
	slices.Sort(names)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		if s.conflict[name] {
			lines = append(lines, fmt.Sprintf("SUGGEST-CONFLICT %s: the references disagree about its address", name))
			continue
		}
		lines = append(lines, fmt.Sprintf("SUGGEST %s 0x%08x", name, s.addr[name]))
	}
	return lines
}
