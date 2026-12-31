package classes

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/seeds"
)

// Row is one exported member function as the methods table records it: where it is, which class and header it belongs
// to, the member its code touches (when it touches exactly one) and the signature a definition must repeat.
type Row struct {
	Address uint32
	Size    int
	// Class is the qualified class name, Name the method name and Mangled its decorated name.
	Class, Name, Mangled string
	// Header is the path a source includes the class's header by, and Declared says the header declares the method.
	Header   string
	Declared bool
	// Field is the name the header gives the one member the function touches, or "" when it touches none or several, or
	// the header leaves the member unknown. FieldWidth is its width in bytes and FieldType its type as the header
	// declares it.
	Field      string
	FieldWidth int
	FieldType  string
	// Return, Args and the qualifiers are the signature; Convention is "thiscall", "cdecl" and so on.
	Return                  string
	Args                    []string
	Const, Volatile, Static bool
	Ctor, Dtor, Operator    bool
	Convention              string
	Slot                    int
	Scanned                 bool
	Skipped                 string
}

// fieldOf finds the member at offset by name, width and type, walking down to the base class whose header holds it.
func fieldOf(hf *HeaderFile, headers map[*Class]*HeaderFile, offset uint32) (name string, width int, typ string) {
	for hf != nil {
		if hf.Base != nil && int(offset) < hf.Base.Size {
			hf = headers[hf.Base]
			continue
		}
		name, ok := hf.Members[offset]
		if !ok {
			return "", 0, ""
		}
		for _, f := range hf.Class.Layout.Fields {
			if f.Offset == offset {
				return name, f.Width, f.Type
			}
		}
		return "", 0, ""
	}
	return "", 0, ""
}

// Rows lists every exported member function, by address.
func (rep *Report) Rows(headers []HeaderFile) []Row {
	byClass := map[*Class]*HeaderFile{}
	for i := range headers {
		byClass[headers[i].Class] = &headers[i]
	}
	byName := map[string]*Class{}
	for _, c := range rep.Classes {
		byName[c.Name] = c
	}
	var rows []Row
	for _, c := range rep.Classes {
		hf := byClass[c]
		for _, m := range c.Methods {
			s := m.Sym
			r := Row{Address: m.Address, Size: m.Size, Class: c.Name, Name: s.Name, Mangled: m.Raw, Return: s.Return,
				Args: s.Args, Const: s.Const, Volatile: s.Volatile, Static: s.Static, Ctor: s.Ctor, Dtor: s.Dtor,
				Operator: s.Operator, Convention: s.Convention, Slot: m.Slot, Scanned: m.Scanned, Skipped: m.Skipped}
			if hf != nil {
				r.Header, r.Declared = hf.Include, declarable(m, byName) == ""
				if offset, ok := soleField(m); ok {
					r.Field, r.FieldWidth, r.FieldType = fieldOf(hf, byClass, offset)
				}
			}
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		return a.Mangled < b.Mangled
	})
	return rows
}

// soleField returns the offset of the one member a function touches, when its accesses all name the same offset and
// width and none takes an address or indexes.
func soleField(m *Method) (uint32, bool) {
	found, offset, width := false, uint32(0), 0
	for _, a := range m.Accesses {
		if a.Address || a.Indexed || a.Width == 0 {
			return 0, false
		}
		if found && (a.Offset != offset || a.Width != width) {
			return 0, false
		}
		found, offset, width = true, a.Offset, a.Width
	}
	return offset, found
}

// methodsHeader is the first line of the methods table. The first three columns are those of the function table the
// seeds command reads (address, size, kind), so the table is also its --table.
const methodsHeader = "address,size,kind,class,method,mangled,header,declared,field,field_width,field_type,return," +
	"args,const,volatile,static,ctor,dtor,operator,convention,slot,scanned,skipped"

// CSVMethods writes the methods table: one line per exported member function, by address.
func CSVMethods(rows []Row) string {
	var b strings.Builder
	b.WriteString(methodsHeader + "\n")
	for _, r := range rows {
		slot := ""
		if r.Slot >= 0 {
			slot = strconv.Itoa(r.Slot)
		}
		width := ""
		if r.FieldWidth > 0 {
			width = strconv.Itoa(r.FieldWidth)
		}
		fmt.Fprintf(&b, "0x%08x,%d,program,%s,%s,%s,%s,%t,%s,%s,%s,%s,%s,%t,%t,%t,%t,%t,%t,%s,%s,%t,%s\n",
			r.Address, r.Size, csvField(r.Class), csvField(r.Name), csvField(r.Mangled), csvField(r.Header), r.Declared,
			csvField(r.Field), width, csvField(r.FieldType), csvField(r.Return), csvField(strings.Join(r.Args, "|")),
			r.Const, r.Volatile, r.Static, r.Ctor, r.Dtor, r.Operator, r.Convention, slot, r.Scanned,
			csvField(r.Skipped))
	}
	return b.String()
}

// ReadRows reads a methods table written by CSVMethods, by address. A program whose linker folded identical functions
// has several exported names at one address, so an address holds a list, in the table's order.
func ReadRows(r io.Reader) (map[uint32][]Row, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("read the methods table's header: %w", err)
	}
	col := map[string]int{}
	for i, name := range header {
		col[strings.TrimSpace(name)] = i
	}
	for _, need := range strings.Split(methodsHeader, ",") {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("the methods table has no %q column", need)
		}
	}
	out := map[uint32][]Row{}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read the methods table: %w", err)
		}
		if len(rec) < len(header) {
			line, _ := cr.FieldPos(0)
			return nil, fmt.Errorf("the methods table's line %d has %d fields, the header has %d", line, len(rec), len(header))
		}
		get := func(name string) string { return rec[col[name]] }
		addr, err := strconv.ParseUint(get("address"), 0, 32)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", get("address"), err)
		}
		size, _ := strconv.Atoi(get("size"))
		width, _ := strconv.Atoi(get("field_width"))
		slot := -1
		if s := get("slot"); s != "" {
			slot, _ = strconv.Atoi(s)
		}
		var args []string
		if a := get("args"); a != "" {
			args = strings.Split(a, "|")
		}
		flag := func(name string) bool { return get(name) == "true" }
		address := uint32(addr) //nolint:gosec // G115: parsed as 32 bits
		out[address] = append(out[address], Row{Address: address, Size: size, Class: get("class"), Name: get("method"),
			Mangled: get("mangled"), Header: get("header"), Declared: flag("declared"), Field: get("field"),
			FieldWidth: width,
			FieldType:  get("field_type"), Return: get("return"), Args: args, Const: flag("const"),
			Volatile: flag("volatile"), Static: flag("static"), Ctor: flag("ctor"), Dtor: flag("dtor"),
			Operator: flag("operator"), Convention: get("convention"), Slot: slot, Scanned: flag("scanned"),
			Skipped: get("skipped")})
	}
}

func csvField(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// Draft is one candidate source for a member function, written against its class's shared header.
type Draft struct {
	// Form describes the candidate for the report, Flags is the switch set and Render writes the source.
	Form, Flags string
	Render      func(address uint32, size int) string
}

// signatureType is the type a getter returns or a setter takes, which a member the function touches should have.
func signatureType(r Row, f seeds.Facts) string {
	switch f.Kind {
	case seeds.KindGet:
		return r.Return
	case seeds.KindSet:
		if len(r.Args) == 1 {
			return r.Args[0]
		}
	}
	return ""
}

// compatible reports whether a member of type field can be returned as, or set from, a value of type sig without a
// conversion the language refuses: a pointer, a reference or an enum needs a member of that very type, while the
// arithmetic types convert among themselves.
func compatible(sig, field string) bool {
	if sig == "" || sig == field {
		return true
	}
	return !strings.ContainsAny(sig, "*&") && !strings.HasPrefix(sig, "enum ") && !strings.Contains(sig, "union ") &&
		!strings.ContainsAny(field, "*&") && !strings.HasPrefix(field, "enum ")
}

// DraftsAt writes the candidates for the function at one address, for every exported name the address has. A linker
// that folds identical functions leaves several classes' getters at one address; each class gives a draft, and the ones
// whose member has the type the method's own signature gives come first, because the others do not compile.
func DraftsAt(rows []Row, f seeds.Facts, flagSets []string) []Draft {
	fits := func(r Row) bool { return r.FieldType != "" && r.FieldType == signatureType(r, f) }
	ordered := append([]Row(nil), rows...)
	sort.SliceStable(ordered, func(i, j int) bool { return fits(ordered[i]) && !fits(ordered[j]) })
	var out []Draft
	for _, r := range ordered {
		out = append(out, Drafts(r, f, flagSets)...)
	}
	return out
}

// Drafts writes the candidates for a member function whose instructions the seed reader took (a getter, a setter, a
// store of a constant or a returned constant), as the definition of the method against the class's header: the member
// is the one the header names, so the source does not carry a struct of its own. It returns none when the function is
// not a member the table can draft: no header, a static member, a constructor or destructor, a member the header
// leaves unknown, or a field of another width than the instruction used.
func Drafts(r Row, f seeds.Facts, flagSets []string) []Draft {
	switch {
	case r.Header == "" || r.Static || r.Ctor || r.Dtor || r.Operator || r.Convention != "thiscall":
		return nil
	case !r.Declared:
		return nil // the header does not declare the method (a template instance, a type nested in a class)
	case f.Kind != seeds.KindConst && !compatible(signatureType(r, f), r.FieldType):
		return nil // a member of another type than the signature's pointer, reference or enum would not compile
	case f.Kind != seeds.KindConst && (r.Field == "" || r.FieldWidth != f.Width && f.FPU == ""):
		return nil
	}
	params, body := "", ""
	switch f.Kind {
	case seeds.KindGet:
		if r.Return == "void" || len(r.Args) != 0 {
			return nil
		}
		body = "return " + r.Field + ";"
	case seeds.KindSet:
		if r.Return != "void" || len(r.Args) != 1 {
			return nil
		}
		params, body = r.Args[0]+" value", r.Field+" = value;"
	case seeds.KindStore:
		if r.Return != "void" || len(r.Args) != 0 {
			return nil
		}
		body = fmt.Sprintf("%s = %d;", r.Field, f.Value)
	case seeds.KindConst:
		if r.Return == "void" || len(r.Args) != 0 {
			return nil
		}
		body = fmt.Sprintf("return %d;", f.Value)
	default:
		return nil
	}
	if f.Kind != seeds.KindSet {
		params = strings.Join(r.Args, ", ")
	}
	qualifiers := ""
	if r.Const {
		qualifiers += " const"
	}
	if r.Volatile {
		qualifiers += " volatile"
	}
	var out []Draft
	for _, flags := range flagSets {
		flags := flags
		render := func(address uint32, size int) string {
			return fmt.Sprintf("// 0x%08x MATCH flags=%s size=%d\n#include \"%s\"\n\n%s %s::%s(%s)%s\n{\n    %s\n}\n",
				address, flags, size, r.Header, r.Return, r.Class, r.Name, params, qualifiers, body)
		}
		out = append(out, Draft{Form: "class member " + r.Name, Flags: flags, Render: render})
	}
	return out
}
