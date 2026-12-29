package gate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Listing is the two sides of a comparison as instructions, for a person to read beside each other. It is a disassembly
// of the target, so it is for the screen of whoever holds the target and is never committed. Set Config.Listing to one
// and Check fills it; a Listing belongs to one Check at a time and is never shared by checks that run together.
type Listing struct {
	Target, Candidate []string
}

// fixupFill is the byte listed puts under every byte a fixup covers, so that what the linker will fill reads as one
// recognisable address and not as a number the compiler chose.
const fixupFill = 0x11

// fixupWord is that fill as the 32-bit operand it makes.
const fixupWord = 0x11111111

var listingNumber = regexp.MustCompile(`0x[0-9a-f]+`)

// listed writes 32-bit code one instruction to a line. A jump shows its offset from the function's start, so that the
// same jump reads the same on both sides. A call's target and a number that is an address (one a fixup covers, or one
// inImage says lies in the program) read "A". Any other number, however large, is shown as it is: a constant that
// differs must stay visible.
func listed(code []byte, covered []bool, inImage func(uint32) bool) []string {
	code = append([]byte(nil), code...)
	for i := range code {
		if i < len(covered) && covered[i] {
			code[i] = fixupFill
		}
	}
	var out []string
	for pos := 0; pos < len(code); {
		inst, err := x86asm.Decode(code[pos:], 32)
		if err != nil || inst.Len < 1 {
			out = append(out, "(data)")
			break
		}
		line := x86asm.IntelSyntax(inst, uint64(pos), nil)
		if rel, ok := inst.Args[0].(x86asm.Rel); ok {
			if inst.Op == x86asm.CALL {
				line = "call A"
			} else {
				line = fmt.Sprintf("%s +0x%x", strings.ToLower(inst.Op.String()), pos+inst.Len+int(rel))
			}
		}
		out = append(out, listingNumber.ReplaceAllStringFunc(line, func(num string) string {
			v, err := strconv.ParseUint(num[2:], 16, 64)
			if err == nil && (v == fixupWord || (v <= 0xffffffff && inImage != nil && inImage(uint32(v)))) {
				return "A"
			}
			return num
		}))
		pos += inst.Len
	}
	return out
}

// Diff is the two listings merged on their longest common part: a line that only the target has starts "-", one only the
// candidate has starts "+", and a shared line starts " ".
func (l Listing) Diff() []string {
	a, b := l.Target, l.Candidate
	table := make([][]int, len(a)+1)
	for i := range table {
		table[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				table[i][j] = table[i+1][j+1] + 1
			} else {
				table[i][j] = max(table[i+1][j], table[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, " "+a[i])
			i, j = i+1, j+1
		case j == len(b) || (i < len(a) && table[i+1][j] >= table[i][j+1]):
			out = append(out, "-"+a[i])
			i++
		default:
			out = append(out, "+"+b[j])
			j++
		}
	}
	return out
}

// fill puts both sides of a comparison in the listing. The candidate's trailing padding, which the gate does not
// compare, is left off.
func (l *Listing) fill(target, candidate []byte, covered []bool, inImage func(uint32) bool) {
	for len(candidate) > 0 && candidate[len(candidate)-1] == 0x90 && (len(covered) < len(candidate) || !covered[len(candidate)-1]) {
		candidate = candidate[:len(candidate)-1]
	}
	l.Target, l.Candidate = listed(target, nil, inImage), listed(candidate, covered, inImage)
}
