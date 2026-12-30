package gate

import (
	"encoding/binary"
	"strings"

	"reddington/internal/adapters/x86/pe"

	"reddington/internal/adapters/x86/family"
)

// symbolResolver turns a fixup's target name into an address.
type symbolResolver struct {
	explicit  map[string]uint32
	fromNames bool
	// names reads the address a decorated name spells, by the rules of the compiler family that wrote the object. nil uses the
	// rule the families share.
	names func(string) (uint32, bool)
	// imports resolves an __imp_ name to the target's import table slot; nil when the target has none.
	imports func(string) (uint32, bool)
	// thunks resolves an import's own name to the jump through its import table slot, as Borland's linker calls it.
	thunks func(string) (uint32, bool)
	// absolute gives the value of a symbol the family's run-time library defines as an absolute number; nil when it has none.
	absolute func(string) (uint32, bool)
	// suggest collects addresses for unknown names; nil collects nothing. resolve never reads it.
	suggest *Suggestions
}

// absoluteSymbols is a family whose run-time library defines symbols as absolute numbers, the same in every program.
type absoluteSymbols interface {
	AbsoluteSymbol(name string) (uint32, bool)
}

// importAddresses turns the target's import table (slot address to "DLL!name") into a lookup of the names an object uses
// for a call through it: __imp_ and the function's name, with a C name's leading underscore and @n suffix as Microsoft's
// compilers decorate a __stdcall import (__imp__SetWindowPos@28), or a C++ name as decorated (__imp_??2@YAPAXI@Z). A name
// that two DLLs export is left out rather than guessed.
func importAddresses(slots map[uint32]string) func(string) (uint32, bool) {
	byName := map[string]uint32{}
	seen := map[string]int{}
	for at, imp := range slots {
		name := imp[strings.Index(imp, "!")+1:]
		byName[name] = at
		seen[name]++
	}
	return func(sym string) (uint32, bool) {
		rest, ok := strings.CutPrefix(sym, "__imp_")
		if !ok || rest == "" {
			return 0, false
		}
		// The compiler put the underscore there, so the DLL's name is always without it. Trying the decorated name too would
		// take a call to exit (__imp__exit) for one to _exit, which MSVCRT.dll also exports.
		if c, ok := strings.CutPrefix(rest, "_"); ok {
			if i := strings.LastIndexByte(c, '@'); i > 0 {
				// Some DLLs export the decorated __stdcall name itself (mspdb60.dll's _MREFOpenByName@24). The @n makes it
				// unmistakable, so it may be matched as it stands.
				if at, ok := byName[rest]; ok && seen[rest] == 1 {
					return at, true
				}
				c = c[:i]
			}
			rest = c
		}
		at, ok := byName[rest]
		return at, ok && seen[rest] == 1
	}
}

// thunkAddresses finds the jumps through the import table (jmp dword ptr [slot]) in the code of a program and names each
// after its import. A linker that calls an import through such a jump leaves the object naming the function itself, with a
// leading underscore for a __cdecl one. A name with two jumps, or two DLLs, is left out rather than guessed.
func thunkAddresses(img *pe.Image, slots map[uint32]string) func(string) (uint32, bool) {
	const executable = 0x20000000
	byName := map[string]uint32{}
	seen := map[string]int{}
	for _, s := range img.Sections {
		if s.Characteristics&executable == 0 {
			continue
		}
		code, err := img.ReadAt(s.VA, int(min(s.RawSize, s.VirtualSize)))
		if err != nil {
			continue
		}
		for i := 0; i+6 <= len(code); i++ {
			if code[i] != 0xff || code[i+1] != 0x25 {
				continue
			}
			if imp, ok := slots[binary.LittleEndian.Uint32(code[i+2:])]; ok {
				name := imp[strings.Index(imp, "!")+1:]
				byName[name] = s.VA + uint32(i)
				seen[name]++
			}
		}
	}
	return func(sym string) (uint32, bool) {
		for _, name := range []string{sym, strings.TrimPrefix(sym, "_")} {
			if at, ok := byName[name]; ok && seen[name] == 1 {
				return at, true
			}
		}
		return 0, false
	}
}

// resolve looks the name up in the explicit map first, then (when enabled) in the name itself, by the family's rules. A name
// that spells two different addresses stays unresolved.
func (r symbolResolver) resolve(name string) (uint32, bool) {
	if a, ok := r.explicit[name]; ok {
		return a, true
	}
	if r.imports != nil {
		if a, ok := r.imports(name); ok {
			return a, true
		}
	}
	if r.thunks != nil {
		if a, ok := r.thunks(name); ok {
			return a, true
		}
	}
	if r.absolute != nil {
		if a, ok := r.absolute(name); ok {
			return a, true
		}
	}
	if !r.fromNames {
		return 0, false
	}
	if r.names != nil {
		return r.names(name)
	}
	return family.AddressFromName(name)
}
