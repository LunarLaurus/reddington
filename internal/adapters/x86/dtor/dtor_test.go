package dtor

import (
	"strings"
	"testing"
)

const header = `#pragma pack(1)
// 0x00000100 size 0x04
class Root {
public:
    virtual ~Root();  // 0x00001000
};
// 0x00000200 size 0x04
class Part {
public:
    ~Part();  // 0x00002000
};
// 0x00000300 size 0x04
class Other {
public:
    ~Other();
};
// 0x00000400 size 0x08
class Thing : public Root {
public:
    Part m04;
};
#pragma pack()
`

func TestChainPutsBasesAndMembersFirst(t *testing.T) {
	d := Parse(header)
	got := strings.Join(d.Needs("Thing"), " ")
	if got != "Root Part Thing" {
		t.Fatalf("needs = %q", got)
	}
}

func TestWriteGivesEachClassItsForm(t *testing.T) {
	d := Parse(header)
	src := d.Write("Thing", map[string]Form{"Thing": Inline, "Root": Inline, "Part": Declared}, nil)
	for _, want := range []string{"    virtual ~Thing() {}\n", "    ~Part();\n", "    virtual ~Root() {}\n"} {
		if !strings.Contains(src, want) {
			t.Fatalf("missing %q in\n%s", want, src)
		}
	}
	if strings.Contains(src, "Other") || strings.Contains(src, "0x00002000") {
		t.Fatalf("unwanted text in\n%s", src)
	}
}

func TestWriteTakesBodiesAndDeclarations(t *testing.T) {
	d := Parse(header)
	src := d.Write("Thing", map[string]Form{"Part": Body}, map[string]Known{"Part": {Declare: "void Close();", Statements: "Close();"}})
	for _, want := range []string{"    void Close();\n", "    ~Part() { Close(); }\n"} {
		if !strings.Contains(src, want) {
			t.Fatalf("missing %q in\n%s", want, src)
		}
	}
}

func TestSearchFollowsTheBlamedClass(t *testing.T) {
	tried := 0
	got := Search([]string{"Root", "Part", "Thing"}, nil, nil, 100, func(f map[string]Form) Score {
		tried++
		switch {
		case f["Part"] != Declared:
			return Score{Distance: 0, Reason: "the code it uses at 0x00002000 (@Part@$bdtr$qv) differs from the target at byte 3"}
		case f["Root"] != Implicit:
			return Score{Distance: 0, Reason: "the code it uses at 0x00001000 (@Root@$bdtr$qv) differs from the target at byte 3"}
		}
		return Score{Same: true}
	})
	if !got.Score.Same || got.Forms["Part"] != Declared || got.Forms["Root"] != Implicit {
		t.Fatalf("got %+v after %d", got, tried)
	}
	if tried > 14 {
		t.Fatalf("tried %d forms, the blame line should lead there", tried)
	}
}

func TestBlamedNamesATemplate(t *testing.T) {
	if n := Blamed("the code it uses at 0x1 (@%List$t4Item%@$bdtr$qv) differs"); n != "List" {
		t.Fatalf("blamed %q", n)
	}
}

func TestImplicitKeepsTheSlotAVirtualDestructorIntroduces(t *testing.T) {
	src := Parse(header).Write("Thing", map[string]Form{"Root": Implicit}, nil)
	if !strings.Contains(src, "    virtual ~Root() {}\n") {
		t.Fatalf("the slot is gone:\n%s", src)
	}
}

// Every single change from a set is tried before the search goes on from any of them: one that looks nearer must not
// shut out the one that is right.
func TestEveryChangeIsTriedBeforeGoingOn(t *testing.T) {
	names := []string{"A", "B", "C", "D", "E"}
	got := Search(names, nil, nil, 40, func(f map[string]Form) Score {
		all := Implicit
		for _, n := range names[:4] {
			if f[n] != all {
				// changing A looks nearer and leads nowhere
				if f["A"] == Inline {
					return Score{Distance: 1}
				}
				return Score{Distance: 50}
			}
		}
		if f["E"] == Declared {
			return Score{Same: true}
		}
		return Score{Distance: 9}
	})
	if !got.Score.Same {
		t.Fatalf("not found in %d: %+v", got.Tried, got)
	}
}
