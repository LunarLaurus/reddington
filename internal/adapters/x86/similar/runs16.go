package similar

import (
	"regexp"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/twins"
)

var (
	stackSlot16 = regexp.MustCompile(`\[bp([+-](0x)?[0-9a-f]+)?\]`)
	register16  = regexp.MustCompile(`\b([abcd][xlh]|[sd]i|[sb]p)\b`)
	address16   = regexp.MustCompile(`0x[0-9a-f]{3,8}`)
)

// Lines16 is Lines for a 16-bit function at segment:offset va; fixed says what the loader writes where.
func Lines16(code []byte, va uint32, fixed twins.Fixed) ([]Line, bool) {
	shape, _, ok := twins.Mask16(code, va, fixed)
	if !ok {
		return nil, false
	}
	var out []Line
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 16)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return nil, false
		}
		text := x86asm.IntelSyntax(inst, 0, nil)
		exact := string(shape[at : at+inst.Len])
		if _, rel := inst.Args[0].(x86asm.Rel); rel {
			text = jumpBy.ReplaceAllString(text, " L")
			exact = text
		}
		if exact != text && string(code[at:at+inst.Len]) != exact { // an address was masked
			text = address16.ReplaceAllString(text, "A")
		}
		text = stackSlot16.ReplaceAllString(text, "[S]")
		out = append(out, Line{At: at, Len: inst.Len, Exact: exact, Loose: register16.ReplaceAllString(text, "R")})
		at += inst.Len
	}
	return out, true
}
