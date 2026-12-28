package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
	"reddington/internal/permute"
)

// A draft that a person could have written either way is offered in order as the machine code has it, with and
// without the tail that two ways end with joined, besides the forms that restructure it.
func TestDraftOffersTheInOrderFormAsItStandsAndJoined(t *testing.T) {
	f, err := csrc.Parse("int f(int a) { int v0; if (a) { v0 = 1; L: g_00410000 = v0; return v0; } v0 = 2; goto L; }")
	if err != nil {
		t.Fatal(err)
	}
	texts := withStructure([]*csrc.File{f})
	var joined bool
	for _, text := range texts {
		one := strings.Join(strings.Fields(text), " ")
		joined = joined || strings.Contains(one, "if (!a) { v0 = 2; } else { v0 = 1; }")
	}
	if !joined {
		t.Errorf("no joined form in\n%s", strings.Join(texts, "\n----\n"))
	}
}

// The in-order form itself, without the habits that the other in-order form adds, is one of the drafts.
func TestDraftOffersTheInOrderFormWithoutHabits(t *testing.T) {
	f, err := csrc.Parse("int f(int a) { int v0; v0 = 0; M: if (v0 >= a) goto E; v0 = v0 + 1; goto M; " +
		"E: if (a) { v0 = 1; L: g_00410000 = v0; return v0; } v0 = 2; goto L; }")
	if err != nil {
		t.Fatal(err)
	}
	inOrder := permute.InOrder(f).String()
	if inOrder == permute.Habits(permute.InOrder(f)).String() || inOrder == f.String() ||
		inOrder == permute.InOrderJoined(f).String() {
		t.Fatalf("the source does not tell the forms apart:\n%s", inOrder)
	}
	for _, text := range withStructure([]*csrc.File{f}) {
		if text == inOrder {
			return
		}
	}
	t.Errorf("the in-order form is not among the drafts:\n%s", inOrder)
}
