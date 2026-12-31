package layout

import (
	"reflect"
	"testing"
)

func obs(fn, prop string, accesses ...Access) Observation {
	return Observation{Function: fn, Property: prop, Accesses: accesses}
}

func rd(off uint32, width int) Access { return Access{Offset: off, Width: width, Read: true} }

func wr(off uint32, width int) Access { return Access{Offset: off, Width: width, Write: true} }

func fieldAt(l Layout, off uint32) *Field {
	for i := range l.Fields {
		if l.Fields[i].Offset == off {
			return &l.Fields[i]
		}
	}
	return nil
}

func hasConflict(l Layout, kind string, off uint32) bool {
	for _, c := range l.Conflicts {
		if c.Kind == kind && c.Offset == off {
			return true
		}
	}
	return false
}

func TestAccessesAtOneOffsetAndWidthMakeOneMember(t *testing.T) {
	l := Merge([]Observation{obs("GetA", "", rd(8, 4)), obs("SetA", "", wr(8, 4)), obs("Other", "", rd(12, 2))})
	if len(l.Fields) != 2 || len(l.Conflicts) != 0 {
		t.Fatalf("%+v", l)
	}
	f := fieldAt(l, 8)
	if f == nil || f.Type != "int" || !reflect.DeepEqual(f.Readers, []string{"GetA"}) ||
		!reflect.DeepEqual(f.Writers, []string{"SetA"}) {
		t.Errorf("member at 8: %+v", f)
	}
	if g := fieldAt(l, 12); g == nil || g.Type != "short" {
		t.Errorf("member at 12: %+v", g)
	}
}

func TestTheTypeComesFromTheSignAndFloatLoads(t *testing.T) {
	l := Merge([]Observation{
		obs("a", "", Access{Offset: 0, Width: 1, Read: true, Sign: "unsigned"}),
		obs("b", "", Access{Offset: 2, Width: 2, Read: true, Sign: "unsigned"}),
		obs("c", "", Access{Offset: 4, Width: 4, Read: true, Float: "float"}),
		obs("d", "", Access{Offset: 8, Width: 8, Read: true, Float: "double"}),
		obs("e", "", Access{Offset: 16, Width: 10, Read: true, Float: "long double"}),
		obs("f", "", Access{Offset: 32, Width: 4, Read: true, Sign: "unsigned"}),
	})
	want := map[uint32]string{0: "unsigned char", 2: "unsigned short", 4: "float", 8: "double", 16: "long double",
		32: "unsigned int"}
	for off, typ := range want {
		if f := fieldAt(l, off); f == nil || f.Type != typ {
			t.Errorf("member at %d: %+v, want type %s", off, f, typ)
		}
	}
}

func TestAFloatAlsoMovedThroughAnIntegerRegisterStaysAFloat(t *testing.T) {
	l := Merge([]Observation{
		obs("load", "", Access{Offset: 4, Width: 4, Read: true, Float: "float"}),
		obs("copy", "", rd(4, 4), wr(4, 4)),
	})
	if len(l.Conflicts) != 0 || fieldAt(l, 4) == nil || fieldAt(l, 4).Type != "float" {
		t.Errorf("%+v", l)
	}
}

func TestADoubleCopiedAsTwoWordsIsNotAConflict(t *testing.T) {
	l := Merge([]Observation{
		obs("load", "", Access{Offset: 8, Width: 8, Read: true, Float: "double"}),
		obs("copy", "", rd(8, 4), rd(12, 4)),
	})
	if len(l.Conflicts) != 0 || len(l.Fields) != 1 || l.Fields[0].Type != "double" {
		t.Errorf("%+v", l)
	}
}

func TestATestOfOneByteInsideAMemberIsABitOfTheMember(t *testing.T) {
	l := Merge([]Observation{
		obs("flags", "", rd(4, 4)),
		obs("isBig", "", Access{Offset: 5, Width: 1, Read: true, Mask: 0x04, HasMask: true}),
	})
	f := fieldAt(l, 4)
	if len(l.Conflicts) != 0 || f == nil || !reflect.DeepEqual(f.Bits, []uint32{0x0400}) || fieldAt(l, 5) != nil {
		t.Errorf("%+v", l)
	}
}

func TestAByteTestWithNoMemberAroundItIsAByteMemberWithABit(t *testing.T) {
	l := Merge([]Observation{obs("isBig", "", Access{Offset: 9, Width: 1, Read: true, Mask: 0x02, HasMask: true})})
	f := fieldAt(l, 9)
	if f == nil || f.Type != "char" || !reflect.DeepEqual(f.Bits, []uint32{0x02}) {
		t.Errorf("%+v", l)
	}
}

func TestTwoWidthsAtOneOffsetAreAConflictAndNeitherBecomesAMember(t *testing.T) {
	l := Merge([]Observation{obs("a", "", rd(4, 4)), obs("b", "", rd(4, 1)), obs("c", "", rd(16, 4))})
	if !hasConflict(l, "width", 4) {
		t.Errorf("no width conflict at 4: %+v", l.Conflicts)
	}
	if fieldAt(l, 4) != nil || fieldAt(l, 16) == nil {
		t.Errorf("members %+v: the conflicted offset must be left unknown and the other kept", l.Fields)
	}
}

func TestAnAccessInsideAMemberAtAnotherOffsetIsAnOverlap(t *testing.T) {
	l := Merge([]Observation{obs("a", "", rd(4, 4)), obs("b", "", rd(6, 1))})
	if !hasConflict(l, "overlap", 4) || len(l.Fields) != 0 {
		t.Errorf("%+v", l)
	}
}

func TestAccessesThatCrossAreAnOverlap(t *testing.T) {
	l := Merge([]Observation{obs("a", "", rd(4, 4)), obs("b", "", rd(6, 4))})
	if !hasConflict(l, "overlap", 4) || len(l.Fields) != 0 {
		t.Errorf("%+v", l)
	}
}

func TestSignedAndUnsignedReadsOfOneMemberAreASignConflictAndTheMemberStays(t *testing.T) {
	l := Merge([]Observation{
		obs("a", "", Access{Offset: 4, Width: 2, Read: true, Sign: "signed"}),
		obs("b", "", Access{Offset: 4, Width: 2, Read: true, Sign: "unsigned"}),
	})
	f := fieldAt(l, 4)
	if !hasConflict(l, "sign", 4) || f == nil || f.Type != "short" {
		t.Errorf("%+v", l)
	}
}

func TestAFloatLoadAndAnIntegerFPULoadAreATypeConflict(t *testing.T) {
	l := Merge([]Observation{
		obs("a", "", Access{Offset: 4, Width: 4, Read: true, Float: "float"}),
		obs("b", "", Access{Offset: 4, Width: 4, Read: true, FPUInt: true}),
	})
	if !hasConflict(l, "type", 4) || fieldAt(l, 4) == nil || fieldAt(l, 4).Type != "int" {
		t.Errorf("%+v", l)
	}
}

func TestAMemberIsNamedOnlyWhenEveryGetterAgreesAndNamesOneMember(t *testing.T) {
	l := Merge([]Observation{obs("GetSides", "Sides", rd(8, 4)), obs("SetSides", "Sides", wr(8, 4))})
	if f := fieldAt(l, 8); f == nil || f.Name != "Sides" || f.NameFrom == "" {
		t.Errorf("agreeing names: %+v", f)
	}
	l = Merge([]Observation{obs("GetSides", "Sides", rd(8, 4)), obs("GetEdges", "Edges", rd(8, 4))})
	if f := fieldAt(l, 8); f == nil || f.Name != "" {
		t.Errorf("disagreeing names: %+v", f)
	}
	l = Merge([]Observation{obs("GetBoth", "Both", rd(8, 4), rd(12, 4))})
	if f := fieldAt(l, 8); f == nil || f.Name != "" {
		t.Errorf("a function that touches two members names neither: %+v", f)
	}
}

func hinted(fn, typ string, width int, a Access) Observation {
	return Observation{Function: fn, Hint: typ, HintWidth: width, Accesses: []Access{a}}
}

func TestAGetterOrSetterSignatureGivesTheMemberItsType(t *testing.T) {
	l := Merge([]Observation{
		hinted("IsOn", "bool", 1, rd(4, 1)),
		hinted("SetOwner", "const Tag_*", 4, wr(8, 4)),
		hinted("GetKind", "enum eKind", 4, rd(12, 4)),
	})
	for off, want := range map[uint32]string{4: "bool", 8: "const Tag_*", 12: "enum eKind"} {
		if f := fieldAt(l, off); f == nil || f.Type != want || f.TypeFrom == "" {
			t.Errorf("member at %d: %+v, want type %s", off, f, want)
		}
	}
}

func TestSignatureTypesThatDisagreeOrDoNotFitTheAccessAreNotUsed(t *testing.T) {
	l := Merge([]Observation{
		hinted("GetA", "unsigned int", 4, rd(0, 4)),
		hinted("GetB", "int", 4, rd(0, 4)), // two different types for one member
		hinted("GetC", "int", 4, rd(8, 1)), // a type of 4 bytes for a 1-byte access
		// a bit of a byte, not a bool member
		hinted("IsBit", "bool", 1, Access{Offset: 12, Width: 1, Read: true, Mask: 4, HasMask: true}),
	})
	if f := fieldAt(l, 0); f == nil || f.Type != "int" || f.TypeFrom != "" {
		t.Errorf("member at 0: %+v", f)
	}
	if f := fieldAt(l, 8); f == nil || f.Type != "char" || f.TypeFrom != "" {
		t.Errorf("member at 8: %+v", f)
	}
	if f := fieldAt(l, 12); f == nil || f.Type != "char" || f.TypeFrom != "" {
		t.Errorf("member at 12: %+v", f)
	}
}

func TestAddressesAndIndexedAccessesAreListedNotTurnedIntoMembers(t *testing.T) {
	l := Merge([]Observation{obs("a", "", Access{Offset: 16, Address: true}, Access{Offset: 32, Indexed: true})})
	if len(l.Fields) != 0 || !reflect.DeepEqual(l.Addresses, []uint32{16}) ||
		!reflect.DeepEqual(l.Indexed, []uint32{32}) {
		t.Errorf("%+v", l)
	}
}
