package classes

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family/msvc"
	"reddington/internal/adapters/x86/seeds"
)

func rowsOf(t *testing.T) (map[string]Row, *program) {
	t.Helper()
	p := build(t, shape{rtti: true, exportCtors: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	rows := rep.Rows(rep.Headers("ds"))
	byName := map[string]Row{}
	for _, r := range rows {
		byName[r.Class+"::"+r.Name] = r
	}
	return byName, p
}

func TestARowNamesTheMemberTheFunctionTouchesEvenWhenTheBaseHoldsIt(t *testing.T) {
	rows, _ := rowsOf(t)
	for name, want := range map[string]string{
		"Shape::GetSides":   "m_Sides",
		"Shape::SetSides":   "m_Sides",
		"Circle::GetRadius": "m_Radius",
		"Circle::GetOuter":  "m_Sides",
		"Shape::IsBig":      "m_IsBig",
		"Shape::Area":       "fc",
		"Shape::Shape":      "",
		"Circle::Circle":    "",
	} {
		r, ok := rows[name]
		if !ok {
			t.Errorf("no row for %s", name)
			continue
		}
		if r.Field != want {
			t.Errorf("%s touches %q, want %q", name, r.Field, want)
		}
	}
	if r := rows["Circle::GetOuter"]; r.Header != "ds/Circle.h" {
		t.Errorf("header %q", r.Header)
	}
}

func TestTheMethodsTableReadsBackAndIsAlsoTheSeedsFunctionTable(t *testing.T) {
	p := build(t, shape{rtti: true, exportCtors: true, exportNew: true})
	rep, err := Build(p.img, Options{Reader: msvc.Family{}})
	if err != nil {
		t.Fatal(err)
	}
	rows := rep.Rows(rep.Headers("ds"))
	text := CSVMethods(rows)
	if !strings.HasPrefix(text, "address,size,kind,class,") || !strings.Contains(text, ",program,Shape,GetSides,") {
		t.Fatalf("table:\n%s", text)
	}
	back, err := ReadRows(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, list := range back {
		read += len(list)
	}
	if read != len(rows) {
		t.Fatalf("%d rows read back of %d", read, len(rows))
	}
	for _, r := range rows {
		var got Row
		for _, c := range back[r.Address] {
			if c.Mangled == r.Mangled {
				got = c
			}
		}
		if got.Class != r.Class || got.Name != r.Name || got.Field != r.Field || got.Return != r.Return ||
			got.FieldType != r.FieldType || strings.Join(got.Args, "|") != strings.Join(r.Args, "|") ||
			got.Const != r.Const || got.Slot != r.Slot {
			t.Errorf("row %+v read back as %+v", r, got)
		}
	}
}

func TestAMethodsTableRowShorterThanItsHeaderIsAnErrorNotAPanic(t *testing.T) {
	_, err := ReadRows(strings.NewReader(methodsHeader + "\n0x00401000,4\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2 has 2 fields") {
		t.Fatalf("error %v", err)
	}
}

func TestTheFunctionsOfAClassThatShareAnAddressAreAllDraftedAndTheOneThatFitsComesFirst(t *testing.T) {
	// Three classes whose getters the linker folded to one address. A sorts first and has a member of another
	// arithmetic type than its method returns, which converts; B has a member of exactly that type; C's method
	// returns a pointer and its member is an int, which does not compile and is not drafted.
	converts := Row{Address: 0x401000, Class: "A", Name: "GetN", Header: "ds/A.h", Declared: true, Field: "f4",
		FieldWidth: 4, FieldType: "unsigned int", Return: "int", Convention: "thiscall", Const: true}
	fitting := Row{Address: 0x401000, Class: "B", Name: "GetM", Header: "ds/B.h", Declared: true, Field: "m_M",
		FieldWidth: 4, FieldType: "int", Return: "int", Convention: "thiscall", Const: true}
	pointer := Row{Address: 0x401000, Class: "C", Name: "GetP", Header: "ds/C.h", Declared: true, Field: "f4",
		FieldWidth: 4, FieldType: "int", Return: "const Foo*", Convention: "thiscall", Const: true}
	facts := seeds.Facts{Kind: seeds.KindGet, Offset: 4, Width: 4}
	got := DraftsAt([]Row{converts, fitting, pointer}, facts, []string{"/O1"})
	if len(got) != 2 || !strings.Contains(got[0].Render(0x401000, 4), "B::GetM") ||
		!strings.Contains(got[1].Render(0x401000, 4), "A::GetN") {
		t.Fatalf("drafts: %+v", got)
	}
}

func TestAMethodTheHeaderDoesNotDeclareIsNotDrafted(t *testing.T) {
	r := Row{Address: 0x401000, Class: "A", Name: "GetS", Header: "ds/A.h", Declared: false, Field: "m_S",
		FieldWidth: 4, FieldType: "int", Return: "int", Convention: "thiscall"}
	if got := Drafts(r, seeds.Facts{Kind: seeds.KindGet, Offset: 4, Width: 4}, []string{"/O1"}); len(got) != 0 {
		t.Errorf("%d drafts, want none: the header does not declare the method", len(got))
	}
	r.Declared = true
	if got := Drafts(r, seeds.Facts{Kind: seeds.KindGet, Offset: 4, Width: 4}, []string{"/O1"}); len(got) != 1 {
		t.Errorf("%d drafts, want one once the header declares it", len(got))
	}
}

func TestACompatibleMemberTypeIsTheSameTypeOrOneArithmeticTypeForAnother(t *testing.T) {
	for _, c := range []struct {
		sig, field string
		want       bool
	}{
		{"int", "int", true}, {"int", "unsigned int", true}, {"bool", "char", true}, {"float", "int", true},
		{"const Foo*", "const Foo*", true}, {"const Foo*", "int", false}, {"Foo&", "int", false},
		{"enum eKind", "int", false}, {"enum eKind", "enum eKind", true}, {"int", "const Foo*", false},
		{"", "int", true},
	} {
		if got := compatible(c.sig, c.field); got != c.want {
			t.Errorf("compatible(%q, %q) = %v, want %v", c.sig, c.field, got, c.want)
		}
	}
}

func facts(t *testing.T, p *program, name string) seeds.Facts {
	t.Helper()
	code, err := p.img.ReadAt(p.addr[name], 16)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := seeds.Read(code[:func() int {
		for i, b := range code {
			if b == 0xC3 || b == 0xC2 {
				if b == 0xC2 {
					return i + 3
				}
				return i + 1
			}
		}
		return len(code)
	}()])
	if !ok {
		t.Fatalf("%s is not a seed function", name)
	}
	return f
}

func TestADraftIsTheMethodDefinedAgainstTheSharedHeader(t *testing.T) {
	rows, p := rowsOf(t)
	get := Drafts(rows["Shape::GetSides"], facts(t, p, "GetSides"), []string{"/O1", "/O2"})
	if len(get) != 2 {
		t.Fatalf("%d drafts", len(get))
	}
	want := "// 0x00401000 MATCH flags=/O1 size=4\n#include \"ds/Shape.h\"\n\n" +
		"int Shape::GetSides() const\n{\n    return m_Sides;\n}\n"
	if got := get[0].Render(0x401000, 4); got != want {
		t.Errorf("draft:\n%s\nwant\n%s", got, want)
	}
	set := Drafts(rows["Shape::SetSides"], facts(t, p, "SetSides"), []string{"/O1"})
	const wantSet = "void Shape::SetSides(int value)\n{\n    m_Sides = value;\n}"
	if len(set) != 1 || !strings.Contains(set[0].Render(0x401010, 10), wantSet) {
		t.Errorf("set drafts %v", set)
	}
}

func TestNothingIsDraftedWhenTheHeaderDoesNotNameTheMemberOrTheWidthDiffers(t *testing.T) {
	rows, p := rowsOf(t)
	f := facts(t, p, "GetSides")
	r := rows["Shape::GetSides"]
	wide := r
	wide.FieldWidth = 2
	unknown := r
	unknown.Field = ""
	static := r
	static.Static = true
	ctor := r
	ctor.Ctor = true
	for name, row := range map[string]Row{"width": wide, "no member": unknown, "static": static, "constructor": ctor} {
		if got := Drafts(row, f, []string{"/O1"}); len(got) != 0 {
			t.Errorf("%s: %d drafts, want none", name, len(got))
		}
	}
}
