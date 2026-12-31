package demangle

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// vc6Names are decorated names from the PUBLIC lines of the listing that Visual C++ 6.0 SP5 with the Processor Pack
// wrote for testdata/names.cpp (cl /c /O1 /GX /FAs), a synthetic program of classes in namespace geo, each with the
// compiler's own demangled name after the bar. None of it is game code.
const vc6Names = `?total@Shape@geo@@2HA|geo::Shape::total
?g_counter@@3HA|g_counter
?Free@@YAHHPAUPoint@@@Z|Free
??0Shape@geo@@QAE@XZ|geo::Shape::Shape
?Area@Shape@geo@@UBEMXZ|geo::Shape::Area
??3@YAXPAX@Z|operator delete
??1Shape@geo@@UAE@XZ|geo::Shape::~Shape
?GetSides@Shape@geo@@QBEHXZ|geo::Shape::GetSides
?SetSides@Shape@geo@@QAEXH@Z|geo::Shape::SetSides
?Count@Shape@geo@@SAHXZ|geo::Shape::Count
?Tag@Shape@geo@@QCEEGJ@Z|geo::Shape::Tag
?Name@Shape@geo@@QBEPBDXZ|geo::Shape::Name
?Origin@Shape@geo@@QBE?AUPoint@@XZ|geo::Shape::Origin
?Ref@Shape@geo@@QAEAAUPoint@@ABU3@PAU3@@Z|geo::Shape::Ref
?Pick@Shape@geo@@QAE?AW4Colour@@W43@@Z|geo::Shape::Pick
?Big@Shape@geo@@QAE_J_K@Z|geo::Shape::Big
?Mix@Shape@geo@@QAENMNO@Z|geo::Shape::Mix
?Hook@Shape@geo@@QAEXP6AXHPAD@Z@Z|geo::Shape::Hook
?Fill@Shape@geo@@QAEXQAH@Z|geo::Shape::Fill
?Many@Shape@geo@@QAEXABV12@0UPoint@@11@Z|geo::Shape::Many
?Boxed@Shape@geo@@QAE?AU?$Box@H@@U3@U?$Box@D@@@Z|geo::Shape::Boxed
?Dual@Shape@geo@@QAE?AU?$Pair@U?$Box@H@@TBits@@@@PAU3@@Z|geo::Shape::Dual
?Var@Shape@geo@@QAAHPBDZZ|geo::Shape::Var
??4Shape@geo@@QAEAAV01@ABV01@@Z|geo::Shape::operator=
??8Shape@geo@@QBE_NABV01@@Z|geo::Shape::operator==
??AShape@geo@@QBEHH@Z|geo::Shape::operator[]
?Hidden@Shape@geo@@UAEXH@Z|geo::Shape::Hidden
?Probe@Shape@geo@@QDEHXZ|geo::Shape::Probe
?Many2@Shape@geo@@QAEXHABV12@0@Z|geo::Shape::Many2
?Instance@Shape@geo@@SAABV12@XZ|geo::Shape::Instance
?Guarded@Shape@geo@@IAEXH@Z|geo::Shape::Guarded
?Secret@Shape@geo@@AAEXXZ|geo::Shape::Secret
??0Circle@geo@@QAE@H@Z|geo::Circle::Circle
??1Circle@geo@@UAE@XZ|geo::Circle::~Circle
?Radius@Circle@geo@@QBEHXZ|geo::Circle::Radius
??2@YAPAXI@Z|operator new
?UseAll@@YAHXZ|UseAll`

func TestEveryVC6NameIsReadAndItsQualifiedNameIsTheCompilers(t *testing.T) {
	for _, line := range strings.Split(vc6Names, "\n") {
		raw, want, _ := strings.Cut(line, "|")
		sym, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		if got := sym.Qualified(); got != want {
			t.Errorf("%s: qualified name %q, VC6 says %q", raw, got, want)
		}
	}
}

func TestMemberFunctionPartsAreRead(t *testing.T) {
	cases := []struct {
		raw  string
		want Symbol
	}{
		{"?GetSides@Shape@geo@@QBEHXZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "GetSides",
			IsMember: true, Access: Public, Const: true, Convention: "thiscall", Return: "int"}},
		{"?SetSides@Shape@geo@@QAEXH@Z", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "SetSides",
			IsMember: true, Access: Public, Convention: "thiscall", Return: "void", Args: []string{"int"}}},
		{"?Area@Shape@geo@@UBEMXZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Area",
			IsMember: true, Access: Public, Virtual: true, Const: true, Convention: "thiscall", Return: "float"}},
		{"?Count@Shape@geo@@SAHXZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Count",
			IsMember: true, Access: Public, Static: true, Convention: "cdecl", Return: "int"}},
		{"?Guarded@Shape@geo@@IAEXH@Z", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Guarded",
			IsMember: true, Access: Protected, Convention: "thiscall", Return: "void", Args: []string{"int"}}},
		{"?Secret@Shape@geo@@AAEXXZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Secret",
			IsMember: true, Access: Private, Convention: "thiscall", Return: "void"}},
		{"?Tag@Shape@geo@@QCEEGJ@Z", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Tag",
			IsMember: true, Access: Public, Volatile: true, Convention: "thiscall", Return: "unsigned char",
			Args: []string{"unsigned short", "long"}}},
		{"?Probe@Shape@geo@@QDEHXZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Probe",
			IsMember: true, Access: Public, Const: true, Volatile: true, Convention: "thiscall", Return: "int"}},
		{"?Hidden@Shape@geo@@UAEXH@Z", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "Hidden",
			IsMember: true, Access: Public, Virtual: true, Convention: "thiscall", Return: "void",
			Args: []string{"int"}}},
		{"?Instance@Shape@geo@@SAABV12@XZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"},
			Name: "Instance", IsMember: true, Access: Public, Static: true, Convention: "cdecl",
			Return: "const geo::Shape&", Uses: []Use{{"class", "geo::Shape"}}}},
		{"??0Circle@geo@@QAE@H@Z", Symbol{Kind: KindFunction, Scope: []string{"geo", "Circle"}, Name: "Circle",
			IsMember: true, Access: Public, Ctor: true, Convention: "thiscall", Args: []string{"int"}}},
		{"??1Shape@geo@@UAE@XZ", Symbol{Kind: KindFunction, Scope: []string{"geo", "Shape"}, Name: "~Shape",
			IsMember: true, Access: Public, Virtual: true, Dtor: true, Convention: "thiscall"}},
		{"?Free@@YAHHPAUPoint@@@Z", Symbol{Kind: KindFunction, Name: "Free", Access: Global, Convention: "cdecl",
			Return: "int", Args: []string{"int", "Point*"}, Uses: []Use{{"struct", "Point"}}}},
	}
	for _, c := range cases {
		got, err := Parse(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.raw, err)
			continue
		}
		c.want.Raw = c.raw
		if c.want.Access == "" {
			c.want.Access = Global
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got  %+v\n want %+v", c.raw, got, c.want)
		}
	}
}

func TestArgumentTypesReadBackReferencesAndTemplates(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{"?Ref@Shape@geo@@QAEAAUPoint@@ABU3@PAU3@@Z", []string{"Point const&", "Point*"}},
		{"?Many@Shape@geo@@QAEXABV12@0UPoint@@11@Z",
			[]string{"geo::Shape const&", "geo::Shape const&", "Point", "Point", "Point"}},
		// An int does not take a place in the table of earlier types, so the 0 is the class reference.
		{"?Many2@Shape@geo@@QAEXHABV12@0@Z", []string{"int", "const geo::Shape&", "const geo::Shape&"}},
		{"?Hook@Shape@geo@@QAEXP6AXHPAD@Z@Z", []string{"void (__cdecl *)(int, char*)"}},
		{"?Fill@Shape@geo@@QAEXQAH@Z", []string{"int* const"}},
		{"?Var@Shape@geo@@QAAHPBDZZ", []string{"const char*", "..."}},
		{"?Boxed@Shape@geo@@QAE?AU?$Box@H@@U3@U?$Box@D@@@Z", []string{"Box<int>", "Box<char>"}},
		{"?Dual@Shape@geo@@QAE?AU?$Pair@U?$Box@H@@TBits@@@@PAU3@@Z", []string{"Pair<Box<int>, union Bits>*"}},
		{"?Mix@Shape@geo@@QAENMNO@Z", []string{"float", "double", "long double"}},
		{"?Big@Shape@geo@@QAE_J_K@Z", []string{"unsigned __int64"}},
		{"?Pick@Shape@geo@@QAE?AW4Colour@@W43@@Z", []string{"enum Colour"}},
	}
	for _, c := range cases {
		got, err := Parse(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.raw, err)
			continue
		}
		want := make([]string, len(c.want))
		for i, a := range c.want {
			want[i] = strings.ReplaceAll(a, "Point const&", "const Point&")
			want[i] = strings.ReplaceAll(want[i], "geo::Shape const&", "const geo::Shape&")
		}
		if !reflect.DeepEqual(got.Args, want) {
			t.Errorf("%s: arguments %q, want %q", c.raw, got.Args, want)
		}
	}
}

func TestNamedTypesAreCollectedForForwardDeclarations(t *testing.T) {
	cases := []struct {
		raw      string
		uses     []Use
		template bool
	}{
		{"?Many@Shape@geo@@QAEXABV12@0UPoint@@11@Z", []Use{{"class", "geo::Shape"}, {"struct", "Point"}}, false},
		{"?Pick@Shape@geo@@QAE?AW4Colour@@W43@@Z", []Use{{"enum", "Colour"}}, false},
		{"?Dual@Shape@geo@@QAE?AU?$Pair@U?$Box@H@@TBits@@@@PAU3@@Z", []Use{{"union", "Bits"}}, true},
		{"?GetSides@Shape@geo@@QBEHXZ", nil, false},
	}
	for _, c := range cases {
		got, err := Parse(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.raw, err)
			continue
		}
		usesDiffer := (len(c.uses) > 0 || len(got.Uses) > 0) && !reflect.DeepEqual(got.Uses, c.uses)
		if c.template != got.UsesTemplate || usesDiffer {
			t.Errorf("%s: uses %v template %v, want %v %v", c.raw, got.Uses, got.UsesTemplate, c.uses, c.template)
		}
	}
}

func TestReturnTypes(t *testing.T) {
	for raw, want := range map[string]string{
		"?Origin@Shape@geo@@QBE?AUPoint@@XZ":                       "Point",
		"?Name@Shape@geo@@QBEPBDXZ":                                "const char*",
		"?Ref@Shape@geo@@QAEAAUPoint@@ABU3@PAU3@@Z":                "Point&",
		"?Boxed@Shape@geo@@QAE?AU?$Box@H@@U3@U?$Box@D@@@Z":         "Box<int>",
		"??8Shape@geo@@QBE_NABV01@@Z":                              "bool",
		"??4Shape@geo@@QAEAAV01@ABV01@@Z":                          "geo::Shape&",
		"??2@YAPAXI@Z":                                             "void*",
		"?Dual@Shape@geo@@QAE?AU?$Pair@U?$Box@H@@TBits@@@@PAU3@@Z": "Pair<Box<int>, union Bits>",
	} {
		got, err := Parse(raw)
		if err != nil || got.Return != want {
			t.Errorf("%s: return %q, %v; want %q", raw, got.Return, err, want)
		}
	}
}

func TestStaticDataMemberAndGlobal(t *testing.T) {
	got, err := Parse("?total@Shape@geo@@2HA")
	if err != nil || got.Kind != KindData || !got.IsMember || got.Access != Public || got.Type != "int" ||
		got.Class() != "geo::Shape" {
		t.Errorf("%+v, %v", got, err)
	}
	got, err = Parse("?g_counter@@3HA")
	if err != nil || got.Kind != KindData || got.IsMember || got.Name != "g_counter" {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestVFTableNamesTheClassAndItsBases(t *testing.T) {
	got, err := Parse("??_7Shape@geo@@6B@")
	if err != nil || got.Kind != KindVFTable || got.Class() != "geo::Shape" || len(got.Bases) != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	got, err = Parse("??_7Circle@geo@@6BShape@1@Named@@@")
	if err != nil || got.Class() != "geo::Circle" || !reflect.DeepEqual(got.Bases, []string{"geo::Shape", "Named"}) {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestCompilerMadeNamesAreSpecialNotFunctions(t *testing.T) {
	for _, raw := range []string{"??_GShape@geo@@UAEPAXI@Z", "??_EShape@geo@@UAEPAXI@Z", "??_C@_01BJG@?6?$AA@"} {
		got, err := Parse(raw)
		if err != nil || got.Kind != KindSpecial {
			t.Errorf("%s: %+v, %v", raw, got, err)
		}
	}
}

func TestANameNotReadToTheEndIsAnErrorNeverAPartialResult(t *testing.T) {
	for _, raw := range []string{
		"", "plain", "?", "?Foo", "?Foo@@", "?Foo@Bar@@QAEXH", "?Foo@Bar@@QAEXH@ZQ", "?Foo@Bar@@QAEXPA@Z",
		"?Foo@Bar@@QAEX9@Z", "?Foo@Bar@@QAEXV7@@Z", "?Foo@Bar@@QAQXXZ",
	} {
		if got, err := Parse(raw); err == nil {
			t.Errorf("%q was accepted: %+v", raw, got)
		}
	}
	if _, err := Parse("??_7Foo@@6B"); err == nil {
		t.Error("a vftable name cut off after 6B was accepted")
	}
	_, err := Parse("?x@Foo@@QGAEXXZ")
	if err == nil {
		t.Error("a thunk was accepted")
	}
	if _, err := Parse("?a@?1??b@@YAXXZ@4HA"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("a local-scope name: %v, want ErrUnsupported", err)
	}
}
