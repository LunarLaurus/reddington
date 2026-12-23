package gate

import (
	"encoding/binary"

	"reddington/internal/adapters/x86/object"
)

// Unresolved is a fixup Patch could not resolve: its bytes are left as the compiler wrote them.
type Unresolved struct {
	// Offset is the fixup's position inside the function.
	Offset int
	// Symbol is the fixup's target name; empty when the target has no name.
	Symbol string
	// Width is the number of bytes the fixup covers.
	Width int
}

// Patch returns a copy of the function's bytes with every resolvable fixup replaced by the value the linker would write
// for a function placed at address, using the same symbol rules as the comparison (cfg.Symbols, then the names when
// cfg.SymbolsFromNames). Fixups that cannot be resolved are listed and their bytes are left unchanged.
func Patch(f object.Function, address uint32, cfg Config) ([]byte, []Unresolved) {
	out := append([]byte(nil), f.Bytes...)
	var unresolved []Unresolved
	r := cfg.resolver()
	for _, fx := range f.Fixups {
		addr, known := r.resolve(fx.Symbol)
		if fx.Symbol == "" || !known || fx.Width != 4 {
			unresolved = append(unresolved, Unresolved{Offset: int(fx.Offset), Symbol: fx.Symbol, Width: fx.Width})
			continue
		}
		binary.LittleEndian.PutUint32(out[fx.Offset:], fixupValue(fx, f.Bytes, address, addr))
	}
	return out, unresolved
}
