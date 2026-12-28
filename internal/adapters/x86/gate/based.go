package gate

import (
	"fmt"
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/object"
)

// Microsoft C 7.0 loads a segment register once for several far variables only when it is told they share a segment,
// which a source says with __based(__segname("NAME")). __based can also place data at a chosen address, so the gate takes
// one form of it alone: one extern variable or array to a line, in a source file and not a header. Nothing is defined, so
// nothing is placed; and the 16-bit gate checks that every variable so declared is, in the program, in the segment the
// program loads for NAME. The form and the check follow the patch that the SimAnt project wrote for its own need.
var basedDeclRe = regexp.MustCompile(`^[ \t]*extern[ \t]+[A-Za-z_][A-Za-z_0-9 \t]*[ \t]__based[ \t]*\([ \t]*__segname[ \t]*` +
	`\([ \t]*"([A-Za-z_][A-Za-z_0-9]*)"[ \t]*\)[ \t]*\)[ \t]*([A-Za-z_][A-Za-z_0-9]*)[ \t]*(?:\[[ \t0-9]*\][ \t]*)*;[ \t\r]*$`)

// basedDecl is one based extern: the variable's C name and the segment name it was declared with.
type basedDecl struct{ name, segment string }

// stripBased returns src with each based extern line blanked, and those declarations. A line that continues the line
// before it is left as it is, since it may be part of a macro.
func stripBased(src []byte) ([]byte, []basedDecl) {
	lines := strings.Split(string(src), "\n")
	var decls []basedDecl
	continued := false
	for i, line := range lines {
		m := basedDeclRe.FindStringSubmatch(line)
		if m != nil && !continued {
			decls = append(decls, basedDecl{name: m[2], segment: m[1]})
			lines[i] = ""
		}
		end := strings.TrimRight(line, " \t\r")
		continued = strings.HasSuffix(end, `\`) || strings.HasSuffix(end, "??/")
	}
	return []byte(strings.Join(lines, "\n")), decls
}

// checkBased checks each based extern of the function's source against the program: the function refers to it by that
// name (so a macro has not renamed it), the symbol map names it, and it is in the segment the selector of NAME names.
func (c *compare16) checkBased(f object.Function) string {
	for _, d := range c.based {
		symbol := "_" + d.name
		used := false
		for _, fx := range f.Fixups {
			used = used || fx.Symbol == symbol
		}
		if !used {
			return fmt.Sprintf("%s is declared __based, but the function has no reference to %s", d.name, symbol)
		}
		a, ok := c.syms[symbol]
		if !ok {
			return fmt.Sprintf("%s is declared __based, but the symbol map does not name it", d.name)
		}
		loaded := 0
		for ls, s := range c.obj.Segments {
			if s.Name == d.segment && farClass(s) {
				loaded = c.farSeg[ls]
			}
		}
		if loaded == 0 {
			return fmt.Sprintf("%s is based on %q, whose selector the function never loads", d.name, d.segment)
		}
		if int(a>>16) != loaded {
			return fmt.Sprintf("%s is in segment %d, but it is based on %q, which is segment %d", d.name, a>>16, d.segment, loaded)
		}
	}
	return ""
}
