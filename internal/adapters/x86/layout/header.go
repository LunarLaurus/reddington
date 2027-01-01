package layout

import (
	"fmt"
	"sort"
	"strings"
)

// Forward is a named type a declaration in the header uses: a class, struct or union to forward declare, or an enum.
type Forward struct {
	// Kind is "class", "struct", "union" or "enum"; Name is the qualified name.
	Kind, Name string
}

// HeaderMethod is one method declaration of the class.
type HeaderMethod struct {
	// Access is "public", "protected" or "private".
	Access string
	// Text is the declaration without its semicolon, for example "int GetSides() const".
	Text string
}

// BaseRef is the base class of a derived header.
type BaseRef struct {
	// Name is the qualified name and Include the path the header of the base is included by.
	Name, Include string
	// Size is the base's exact size in bytes; the derived class's own members start there.
	Size int
}

// Header is everything WriteHeader writes for one class.
type Header struct {
	// Name is the qualified class name and Kind is "class" or "struct" ("class" when empty).
	Name, Kind string
	// Layout is the merged layout; Size is the exact size or 0, and SizeSource says where it came from.
	Layout     Layout
	Size       int
	SizeSource string
	// Base is the base class whose header is included, or nil for a flat class; WhyFlat says why a class with a known
	// base is written flat.
	Base    *BaseRef
	WhyFlat string
	// VPtr is true when the class has a virtual function table pointer of its own in its first word. VirtualSlots are
	// the virtual declarations in slot order that place it.
	VPtr         bool
	VirtualSlots []string
	// Forwards are the types the method declarations name.
	Forwards []Forward
	// Methods are the method declarations; NotDeclared names the methods left out, each with the reason.
	Methods     []HeaderMethod
	NotDeclared []string
	// Notes are lines the header carries as comments: what was inferred, and the conflicts.
	Notes []string
}

// Ident turns a qualified name into a C identifier: every run of characters that are not letters or digits becomes
// one underscore.
func Ident(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// FileName is the header's file name for a class, such as geo_Shape.h.
func FileName(name string) string { return Ident(name) + ".h" }

// natural reports whether a member of this width may sit at this offset without the compiler padding it.
func natural(offset uint32, width int) bool {
	switch width {
	case 2:
		return offset%2 == 0
	case 4:
		return offset%4 == 0
	case 8:
		return offset%8 == 0
	}
	return width == 1
}

// FieldName is the name of the unknown member at offset: f followed by the offset in hexadecimal.
func FieldName(offset uint32) string { return fmt.Sprintf("f%x", offset) }

// fill writes the unknown members from from up to (not including) to: an int on every 4-byte boundary with 4 bytes
// left, a char otherwise, each named by its offset.
func fill(b *strings.Builder, from, to uint32) {
	for pos := from; pos < to; {
		if pos%4 == 0 && to-pos >= 4 {
			fmt.Fprintf(b, "    int %s;\n", FieldName(pos))
			pos += 4
			continue
		}
		fmt.Fprintf(b, "    char %s;\n", FieldName(pos))
		pos++
	}
}

// members writes the data members from offset start on, and returns the offset after the last and the notes.
func members(b *strings.Builder, h Header, start uint32) (end uint32, notes []string, names map[uint32]string) {
	cursor := start
	used := map[string]bool{}
	names = map[uint32]string{}
	for _, f := range h.Layout.Fields {
		if f.Offset < start {
			continue // the base or the table pointer holds these bytes
		}
		if f.Offset < cursor {
			notes = append(notes, fmt.Sprintf("the member at +%#x overlaps the one before it and is left unknown",
				f.Offset))
			continue
		}
		if !natural(f.Offset, f.Width) || f.Width == 10 {
			notes = append(notes, fmt.Sprintf("the %d-byte member at +%#x is not at its natural alignment and is "+
				"left unknown", f.Width, f.Offset))
			continue
		}
		fill(b, cursor, f.Offset)
		name, comment := FieldName(f.Offset), ""
		if f.Name != "" && !used["m_"+f.Name] {
			name = "m_" + f.Name
			used[name] = true
			comment = fmt.Sprintf("guess from %s", f.NameFrom)
		}
		if f.TypeFrom != "" {
			if comment != "" {
				comment += "; "
			}
			comment += "type from " + f.TypeFrom
		}
		if len(f.Bits) > 0 {
			var bits []string
			for _, m := range f.Bits {
				bits = append(bits, fmt.Sprintf("%#x", m))
			}
			if comment != "" {
				comment += "; "
			}
			comment += "bits " + strings.Join(bits, " ")
		}
		line := fmt.Sprintf("    %s %s;", f.Type, name)
		if comment != "" {
			line = fmt.Sprintf("%-40s // +%#x %s", line, f.Offset, commentText(comment))
		}
		b.WriteString(line + "\n")
		names[f.Offset] = name
		cursor = f.Offset + uint32(f.Width) //nolint:gosec // G115: a small width
	}
	return cursor, notes, names
}

// startOf is the offset the header's own members start at: after the base, or after the table pointer.
func startOf(h Header) uint32 {
	switch {
	case h.Base != nil:
		return uint32(h.Base.Size) //nolint:gosec // G115: a small size
	case h.VPtr:
		return 4
	}
	return 0
}

// MemberNames returns the name of each typed member the header declares, by offset. A member the header leaves unknown
// (a gap, a conflict, a misaligned access) has no entry.
func MemberNames(h Header) map[uint32]string {
	var discard strings.Builder
	_, _, names := members(&discard, h, startOf(h))
	return names
}

// WriteHeader writes the C++ header of a class.
func WriteHeader(h Header) string {
	var b strings.Builder
	guard := strings.ToUpper(Ident(h.Name)) + "_H"
	kind := "class"
	if h.Kind == "struct" {
		kind = "struct"
	}
	parts := strings.Split(h.Name, "::")
	short := parts[len(parts)-1]
	fmt.Fprintf(&b, "// %s: its layout, read from the program's exported member functions by reddington-x86gate "+
		"classes.\n", h.Name)
	b.WriteString("// A member named f<hex> is unknown: the name is its byte offset and the type is the width the\n")
	b.WriteString("// accesses show, unless the comment says the type comes from a method's signature.\n")
	b.WriteString("// A member named m_X is a guess taken from the method named in the comment beside it.\n")
	for _, n := range h.Notes {
		b.WriteString(wrap("// ", n))
	}
	fmt.Fprintf(&b, "#ifndef %s\n#define %s\n\n", guard, guard)
	if h.Base != nil {
		fmt.Fprintf(&b, "#include \"%s\"\n\n", h.Base.Include)
	} else if h.WhyFlat != "" {
		b.WriteString(wrap("// ", h.WhyFlat))
		b.WriteString("\n")
	}
	writeForwards(&b, h)
	for _, ns := range parts[:len(parts)-1] {
		fmt.Fprintf(&b, "namespace %s\n{\n", ns)
	}
	head := fmt.Sprintf("%s %s", kind, short)
	if h.Base != nil {
		head += " : public " + h.Base.Name
	}
	fmt.Fprintf(&b, "%s\n{\npublic:\n", head)
	var body strings.Builder
	start := startOf(h)
	if h.Base == nil && h.VPtr {
		for _, v := range h.VirtualSlots {
			fmt.Fprintf(&body, "    %s;\n", v)
		}
	}
	end, notes, _ := members(&body, h, start)
	tail := uint32(h.Size) //nolint:gosec // G115: a small size
	switch {
	case h.Size > 0 && tail >= end:
		fill(&body, end, tail)
	case h.Size > 0:
		notes = append(notes, fmt.Sprintf("the members read end at +%#x, past the size %d; the size is not "+
			"asserted", end, h.Size))
	}
	b.WriteString(body.String())
	writeMethods(&b, h)
	b.WriteString("};\n")
	for range parts[:len(parts)-1] {
		b.WriteString("}\n")
	}
	if h.Size > 0 && tail >= end {
		fmt.Fprintf(&b, "\n// The size is %d bytes (%s).\ntypedef char %s_size_check[sizeof(%s) == %d ? 1 : -1];\n",
			h.Size, h.SizeSource, Ident(h.Name), h.Name, h.Size)
	}
	for _, n := range notes {
		b.WriteString(wrap("// ", n))
	}
	b.WriteString("\n#endif\n")
	return b.String()
}

// writeForwards declares the types the methods name: a forward declaration for a class, struct or union, a guarded
// placeholder definition for an enum, whose real enumerators the program does not give.
func writeForwards(b *strings.Builder, h Header) {
	fw := append([]Forward(nil), h.Forwards...)
	sort.Slice(fw, func(i, j int) bool { return fw[i].Name < fw[j].Name })
	for _, f := range fw {
		if f.Name == h.Name {
			continue
		}
		parts := strings.Split(f.Name, "::")
		short := parts[len(parts)-1]
		var decl string
		if f.Kind == "enum" {
			decl = fmt.Sprintf("enum %s { %s_unknown_ };", short, short)
		} else {
			decl = fmt.Sprintf("%s %s;", f.Kind, short)
		}
		for i := len(parts) - 2; i >= 0; i-- {
			decl = fmt.Sprintf("namespace %s { %s }", parts[i], decl)
		}
		if f.Kind == "enum" {
			guard := "ENUM_" + strings.ToUpper(Ident(f.Name)) + "_DECLARED"
			fmt.Fprintf(b, "#ifndef %s\n#define %s\n%s\n#endif\n", guard, guard, decl)
			continue
		}
		b.WriteString(decl + "\n")
	}
	if len(fw) > 0 {
		b.WriteString("\n")
	}
}

// writeMethods writes the method declarations by access, and the methods left out as comments.
func writeMethods(b *strings.Builder, h Header) {
	for _, access := range []string{"public", "protected", "private"} {
		var group []string
		for _, m := range h.Methods {
			if m.Access == access {
				group = append(group, m.Text)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(b, "\n%s:\n", access)
		for _, g := range group {
			fmt.Fprintf(b, "    %s;\n", g)
		}
	}
	if len(h.NotDeclared) > 0 {
		b.WriteString("\n    // Exported methods not declared here:\n")
		for _, n := range h.NotDeclared {
			b.WriteString(wrap("    //   ", n))
		}
	}
}

// commentText is text on one line with nothing that continues a // comment onto the next: a backslash, or the trigraph
// that stands for one. The names in it come from the program.
func commentText(text string) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, `\`, "/"), "??", "? ")
	return strings.Join(strings.Fields(text), " ")
}

// wrap writes text as comment lines of at most 120 columns, each starting with prefix.
func wrap(prefix, text string) string {
	var b strings.Builder
	line := prefix
	for _, word := range strings.Fields(commentText(text)) {
		if len(line)+len(word)+1 > 120 && len(line) > len(prefix) {
			b.WriteString(strings.TrimRight(line, " ") + "\n")
			line = prefix
		}
		if len(line) > len(prefix) {
			line += " "
		}
		line += word
	}
	b.WriteString(strings.TrimRight(line, " ") + "\n")
	return b.String()
}
