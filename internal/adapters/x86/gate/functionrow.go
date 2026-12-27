package gate

import (
	"fmt"
	"strings"
)

// RowColumns says which of the optional keys of a function row are written.
type RowColumns int

const (
	// RowSymbol writes the symbol key, even when the symbol is empty.
	RowSymbol RowColumns = 1 << iota
	// RowFlags writes the flags key, even when the flags are empty.
	RowFlags
)

// FunctionRow is the text of one [[function]] table of a function list, with an empty line after it: the name, the
// symbol if with has RowSymbol, the source, the address and the size of f, and the flags if with has RowFlags. It is
// the writer of what LoadFunctions reads, so that the commands which write lists all write them in one form. The
// address is f.Address, not f.AddressText.
func FunctionRow(f Function, with RowColumns) string {
	var b strings.Builder
	b.WriteString("[[function]]\n")
	fmt.Fprintf(&b, "name = %q\n", f.Name)
	if with&RowSymbol != 0 {
		fmt.Fprintf(&b, "symbol = %q\n", f.Symbol)
	}
	fmt.Fprintf(&b, "source = %q\naddress = \"0x%08x\"\nsize = %d\n", f.Source, f.Address, f.Size)
	if with&RowFlags != 0 {
		fmt.Fprintf(&b, "flags = %q\n", f.Flags)
	}
	b.WriteString("\n")
	return b.String()
}
