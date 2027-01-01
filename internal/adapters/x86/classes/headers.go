package classes

import (
	"fmt"
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/demangle"
	"reddington/internal/adapters/x86/layout"
)

// HeaderFile is the header of one class.
type HeaderFile struct {
	// Class is the class the header is for.
	Class *Class
	// Path is the header's path below the output folder: include/<prefix>/<name>.h.
	Path string
	// Include is the path a source includes it by: <prefix>/<name>.h.
	Include string
	// Text is the file's contents.
	Text string
	// Declared and NotDeclared count the exported methods the header declares and leaves out.
	Declared, NotDeclared int
	// Members are the typed members the header declares, by offset, and Base is the class it derives from or nil.
	Members map[uint32]string
	Base    *Class
}

// Headers writes the header of every class that can have one. A template instance cannot, because its name is not a
// class a header can define, and a class nested in another class of the report cannot, because its header would write
// a namespace of the name of that class. prefix is the folder below include/ that holds the headers.
func (rep *Report) Headers(prefix string) []HeaderFile {
	byName := map[string]*Class{}
	for _, c := range rep.Classes {
		byName[c.Name] = c
	}
	var out []HeaderFile
	for _, c := range rep.Classes {
		c.NoHeader = ""
		outer := ""
		if i := strings.LastIndex(c.Name, "::"); i >= 0 {
			outer = c.Name[:i]
		}
		switch {
		case c.Template:
			c.NoHeader = "a template instance"
		case !plainQualified(c.Name):
			c.NoHeader = "a name that is not a plain identifier"
		case outer != "" && byName[outer] != nil && !byName[outer].Template:
			c.NoHeader = "nested in the class " + outer
		}
		if c.NoHeader != "" {
			continue
		}
		out = append(out, rep.header(c, prefix, byName))
	}
	return out
}

// baseOf decides whether a class's header derives from its base's: only when it has one direct base at offset 0 that is
// not virtual, whose size is exact and fits inside the class. The second result says why not.
func baseOf(c *Class, byName map[string]*Class) (*Class, string) {
	switch {
	case len(c.Bases) == 0:
		return nil, ""
	case len(c.Bases) > 1:
		return nil, "the class has several bases; a header with a base per sub-object is not written, so it is flat"
	}
	b := c.Bases[0]
	base := byName[b.Name]
	switch {
	case b.Virtual:
		return nil, fmt.Sprintf("the base %s is virtual and sits where only the object's table says; the header "+
			"is flat", b.Name)
	case b.Offset != 0:
		return nil, fmt.Sprintf("the base %s is at +%#x; the header is flat", b.Name, b.Offset)
	case base == nil || base.NoHeader != "":
		return nil, fmt.Sprintf("the base %s has no header; the header is flat", b.Name)
	case base.Size == 0:
		return nil, fmt.Sprintf("the size of the base %s is not known, so the header is flat and repeats its "+
			"members", b.Name)
	case c.Size > 0 && base.Size > c.Size:
		return nil, fmt.Sprintf("the base %s (%d bytes) is larger than the class (%d bytes); the header is flat",
			b.Name, base.Size, c.Size)
	}
	return base, ""
}

func (rep *Report) header(c *Class, prefix string, byName map[string]*Class) HeaderFile {
	file := layout.FileName(c.Name)
	hf := HeaderFile{Class: c, Path: "include/" + prefix + "/" + file, Include: prefix + "/" + file}
	h := layout.Header{Name: c.Name, Kind: kindKeyword(c), Layout: c.Layout, Size: c.Size, SizeSource: c.SizeSource}
	base, why := baseOf(c, byName)
	if base != nil {
		h.Base = &layout.BaseRef{Name: base.Name, Include: prefix + "/" + layout.FileName(base.Name), Size: base.Size}
	} else {
		h.WhyFlat = why
	}
	primary := c.primaryTable()
	ownTable := primary != nil && h.Base == nil
	if ownTable {
		h.VPtr = true
	}
	slots := map[int]*Method{}
	if ownTable {
		for _, m := range c.Methods {
			if m.Slot >= 0 && declarable(m, byName) == "" {
				slots[m.Slot] = m
			}
		}
		for i := range primary.Slots {
			if m := slots[i]; m != nil {
				h.VirtualSlots = append(h.VirtualSlots, declaration(m.Sym, true))
			} else {
				h.VirtualSlots = append(h.VirtualSlots, fmt.Sprintf("virtual void vf%d()", i))
			}
		}
	}
	uses := map[demangle.Use]bool{}
	seen := map[string]bool{}
	for _, m := range c.Methods {
		if why := declarable(m, byName); why != "" {
			h.NotDeclared = append(h.NotDeclared, fmt.Sprintf("%s: %s", m.Sym.Name, why))
			hf.NotDeclared++
			continue
		}
		if m.Slot >= 0 && ownTable && slots[m.Slot] == m {
			hf.Declared++
			continue // declared in slot order above
		}
		text := declaration(m.Sym, m.Sym.Virtual)
		if seen[text] {
			continue
		}
		seen[text] = true
		h.Methods = append(h.Methods, layout.HeaderMethod{Access: string(m.Sym.Access), Text: text})
		hf.Declared++
		for _, u := range m.Sym.Uses {
			uses[u] = true
		}
	}
	for _, m := range slots {
		for _, u := range m.Sym.Uses {
			uses[u] = true
		}
	}
	for u := range uses {
		h.Forwards = append(h.Forwards, layout.Forward{Kind: u.Kind, Name: u.Name})
	}
	h.Notes = c.notes()
	hf.Text = layout.WriteHeader(h)
	hf.Members, hf.Base = layout.MemberNames(h), base
	return hf
}

func kindKeyword(c *Class) string {
	if c.Kind == "struct" {
		return "struct"
	}
	return "class"
}

// notes are the comment lines a class's header carries.
func (c *Class) notes() []string {
	var out []string
	if c.Size > 0 {
		out = append(out, fmt.Sprintf("Size %d bytes: %s.", c.Size, c.SizeSource))
	}
	switch c.BasesSource {
	case "":
	default:
		var names []string
		for _, b := range c.Bases {
			names = append(names, b.Name)
		}
		out = append(out, fmt.Sprintf("Bases (%s): %s.", c.BasesSource, strings.Join(names, ", ")))
	}
	if len(c.VTables) > 0 {
		primary := "none of them is the table at offset 0"
		if p := c.primaryTable(); p != nil {
			primary = fmt.Sprintf("the one at offset 0 has %d slots", len(p.Slots))
		}
		out = append(out, fmt.Sprintf("Virtual function tables (%s): %d; %s.", c.VTableSource, len(c.VTables), primary))
	}
	out = append(out, c.Notes...)
	for _, k := range c.Layout.Conflicts {
		out = append(out, fmt.Sprintf("Conflict (%s) at +%#x, left unknown: %s", k.Kind, k.Offset, k.Detail))
	}
	if len(c.Layout.Addresses) > 0 {
		out = append(out, "The address of the object was taken at "+offsets(c.Layout.Addresses)+
			": a sub-object or an array.")
	}
	if len(c.Layout.Indexed) > 0 {
		out = append(out, "Indexed from "+offsets(c.Layout.Indexed)+": an array or a table.")
	}
	return out
}

func offsets(v []uint32) string {
	parts := make([]string, len(v))
	for i, o := range v {
		parts[i] = fmt.Sprintf("+%#x", o)
	}
	return strings.Join(parts, ", ")
}

// declarable says why a method cannot be declared in a header, or "" when it can. byName holds the classes of the
// report: a type whose qualifier is one of them is nested in that class, and cannot be named before the class is.
func declarable(m *Method, byName map[string]*Class) string {
	switch {
	case m.Sym.UsesTemplate:
		return "its signature uses a template instance"
	case m.Sym.Name == "operator cast":
		return "a conversion operator: the target type is part of its name"
	case strings.Contains(m.Sym.Name, "<"):
		return "a member function template"
	case !plainMethod(m.Sym.Name):
		return "its name is not a plain identifier"
	}
	for _, u := range m.Sym.Uses {
		if !plainQualified(u.Name) {
			return "its signature uses a name that is not a plain identifier"
		}
		if i := strings.LastIndex(u.Name, "::"); i >= 0 && byName[u.Name[:i]] != nil {
			return "its signature uses " + u.Name + ", a type nested in the class " + u.Name[:i]
		}
	}
	return ""
}

// The names below come from the program's own bytes and go into a header that is compiled.
var (
	plainWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	operator  = regexp.MustCompile(`^operator(?: (?:new|delete)(?:\[\])?|[-+*/%^&|~!=<>,()\[\]]+)$`)
)

// plainQualified reports whether every part of a qualified name is a plain identifier.
func plainQualified(name string) bool {
	for _, part := range strings.Split(name, "::") {
		if !plainWord.MatchString(part) {
			return false
		}
	}
	return true
}

// plainMethod reports whether a header can write the method's name: an identifier, a destructor's or an operator.
func plainMethod(name string) bool {
	return plainWord.MatchString(strings.TrimPrefix(name, "~")) || operator.MatchString(name)
}

// declaration writes a method's declaration without the semicolon.
func declaration(s demangle.Symbol, virtual bool) string {
	var b strings.Builder
	if s.Static {
		b.WriteString("static ")
	}
	if virtual || s.Virtual {
		b.WriteString("virtual ")
	}
	if !s.Ctor && !s.Dtor {
		b.WriteString(s.Return + " ")
	}
	switch s.Convention {
	case "stdcall", "fastcall", "pascal":
		b.WriteString("__" + s.Convention + " ")
	case "cdecl":
		if !s.Static {
			b.WriteString("__cdecl ")
		}
	}
	b.WriteString(s.Name)
	b.WriteString("(" + strings.Join(s.Args, ", ") + ")")
	if s.Const {
		b.WriteString(" const")
	}
	if s.Volatile {
		b.WriteString(" volatile")
	}
	return b.String()
}

// CSVClasses writes the class table: one line per class.
func (rep *Report) CSVClasses(headers []HeaderFile) string {
	var b strings.Builder
	b.WriteString("class,members,size,size_source,bases,bases_source,vtables,methods,scanned,conflicts,header\n")
	path := map[*Class]string{}
	for _, h := range headers {
		path[h.Class] = h.Path
	}
	for _, c := range rep.Classes {
		scanned := 0
		for _, m := range c.Methods {
			if m.Scanned {
				scanned++
			}
		}
		var bases []string
		for _, bs := range c.Bases {
			bases = append(bases, bs.Name)
		}
		size := ""
		if c.Size > 0 {
			size = fmt.Sprint(c.Size)
		}
		fmt.Fprintf(&b, "%s,%d,%s,%s,%s,%s,%d,%d,%d,%d,%s\n", csvField(c.Name), len(c.Layout.Fields), size,
			csvField(c.SizeSource), csvField(strings.Join(bases, " ")), c.BasesSource, len(c.VTables),
			len(c.Methods), scanned, len(c.Layout.Conflicts), csvField(path[c]))
	}
	return b.String()
}

// CSVSites writes every new-expression with a constructor call and the class it could be tied to, or none.
func (rep *Report) CSVSites() string {
	var b strings.Builder
	b.WriteString("site,size,constructor,class,basis\n")
	for _, s := range rep.Sites {
		fmt.Fprintf(&b, "0x%08x,%d,0x%08x,%s,%s\n", s.Site, s.Size, s.Ctor, csvField(s.Class), s.Basis)
	}
	return b.String()
}

// CSVConflicts writes every conflict of every class.
func (rep *Report) CSVConflicts() string {
	var b strings.Builder
	b.WriteString("class,offset,kind,detail\n")
	for _, c := range rep.Classes {
		for _, k := range c.Layout.Conflicts {
			fmt.Fprintf(&b, "%s,%#x,%s,%s\n", csvField(c.Name), k.Offset, k.Kind, csvField(k.Detail))
		}
		for _, n := range c.Notes {
			if strings.HasPrefix(n, "several sizes") {
				fmt.Fprintf(&b, "%s,,size,%s\n", csvField(c.Name), csvField(n))
			}
		}
	}
	return b.String()
}

// Counts are the numbers the command prints.
type Counts struct {
	Classes, WithMembers, WithSize, WithBases, WithVTable, Conflicts, SizeConflicts, Members int
	// NoHeader counts the classes Headers wrote no header for; it is 0 until Headers has run.
	NoHeader int
}

// Count totals the report.
func (rep *Report) Count() Counts {
	var n Counts
	for _, c := range rep.Classes {
		n.Classes++
		if c.NoHeader != "" {
			n.NoHeader++
		}
		if len(c.Layout.Fields) > 0 {
			n.WithMembers++
			n.Members += len(c.Layout.Fields)
		}
		if c.Size > 0 {
			n.WithSize++
		}
		if len(c.Bases) > 0 {
			n.WithBases++
		}
		if len(c.VTables) > 0 {
			n.WithVTable++
		}
		n.Conflicts += len(c.Layout.Conflicts)
		for _, note := range c.Notes {
			if strings.HasPrefix(note, "several sizes") {
				n.SizeConflicts++
			}
		}
	}
	return n
}
