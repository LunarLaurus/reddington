package layout

import (
	"strings"
	"testing"
)

func TestAHeaderNamesUnknownMembersByOffsetAndFillsGapsLikeSeeds(t *testing.T) {
	h := Header{
		Name: "geo::Shape",
		Layout: Layout{Fields: []Field{
			{Offset: 4, Width: 4, Type: "int", Name: "Sides", NameFrom: "GetSides"},
			{Offset: 9, Width: 1, Type: "char", Bits: []uint32{0x04}},
			{Offset: 12, Width: 2, Type: "short"},
		}},
		Size:       20,
		SizeSource: "new at 0x401000",
		Forwards:   []Forward{{"struct", "Point"}, {"enum", "Colour"}},
		Methods: []HeaderMethod{
			{"public", "int GetSides() const"},
			{"private", "void Secret()"},
		},
	}
	got := WriteHeader(h)
	for _, want := range []string{
		"#ifndef GEO_SHAPE_H",
		"struct Point;",
		"#ifndef ENUM_COLOUR_DECLARED",
		"enum Colour { Colour_unknown_ };",
		"namespace geo\n{\nclass Shape\n{\npublic:\n",
		"    int f0;\n",
		"    int m_Sides;",
		"// +0x4 guess from GetSides",
		"    char f8;\n",
		"    char f9;",
		"// +0x9 bits 0x4",
		"    char fa;\n    char fb;\n    short fc;\n",
		"    char fe;\n    char ff;\n    int f10;\n",
		"public:\n    int GetSides() const;\n",
		"private:\n    void Secret();\n",
		"typedef char geo_Shape_size_check[sizeof(geo::Shape) == 20 ? 1 : -1];",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the header lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "char pad") || strings.Contains(got, "[") && strings.Contains(got, "pad[") {
		t.Errorf("a pad array was written:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if len(line) > 120 {
			t.Errorf("a line of %d columns: %s", len(line), line)
		}
	}
}

func TestADerivedHeaderIncludesItsBaseAndStartsAfterIt(t *testing.T) {
	h := Header{
		Name: "Circle",
		Base: &BaseRef{Name: "Shape", Include: "ds/Shape.h", Size: 8},
		Layout: Layout{Fields: []Field{{Offset: 4, Width: 4, Type: "int"},
			{Offset: 8, Width: 4, Type: "int", Name: "Radius", NameFrom: "GetRadius"}}},
		Size: 12,
	}
	got := WriteHeader(h)
	if !strings.Contains(got, "#include \"ds/Shape.h\"") || !strings.Contains(got, "class Circle : public Shape") {
		t.Errorf("no base:\n%s", got)
	}
	if strings.Contains(got, "f4") || !strings.Contains(got, "m_Radius") {
		t.Errorf("the base's member was repeated or the derived member is missing:\n%s", got)
	}
}

func TestAClassWithATablePointerStartsItsMembersAfterIt(t *testing.T) {
	h := Header{
		Name:         "Shape",
		VPtr:         true,
		VirtualSlots: []string{"virtual int Area()", "virtual void vf1()"},
		Layout:       Layout{Fields: []Field{{Offset: 0, Width: 4, Type: "int"}, {Offset: 4, Width: 4, Type: "float"}}},
	}
	got := WriteHeader(h)
	if strings.Contains(got, "f0") || !strings.Contains(got, "virtual int Area();") ||
		!strings.Contains(got, "float f4;") {
		t.Errorf("%s", got)
	}
}

func TestAMemberOffItsAlignmentIsLeftUnknownAndSaid(t *testing.T) {
	h := Header{Name: "S", Layout: Layout{Fields: []Field{{Offset: 4, Width: 8, Type: "double"}}}}
	got := WriteHeader(h)
	const said = "// the 8-byte member at +0x4 is not at its natural alignment"
	if strings.Contains(got, "double") && !strings.Contains(got, said) {
		t.Errorf("%s", got)
	}
	if strings.Contains(got, "    double f4;") {
		t.Errorf("a misaligned double was written as a member:\n%s", got)
	}
}

func TestASizeSmallerThanTheMembersIsNotAsserted(t *testing.T) {
	h := Header{Name: "S", Size: 4, Layout: Layout{Fields: []Field{{Offset: 8, Width: 4, Type: "int"}}}}
	got := WriteHeader(h)
	if strings.Contains(got, "size_check") || !strings.Contains(got, "the size is not asserted") {
		t.Errorf("%s", got)
	}
}
