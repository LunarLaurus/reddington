package libmatch

import (
	"reflect"
	"testing"
)

// Store candidates of one shape share one hash per start, so each must still get the starts of its own hash, and two
// with one hash must both get them.
func TestStoreCandidatesOfOneShapeAreMatchedAsTheLibraryWouldBe(t *testing.T) {
	one, two := body(9, 12), body(40, 12)
	prog := program(0x100)
	copy(prog[0x10:], one)
	copy(prog[0x50:], two)
	starts := []uint32{0x1010, 0x1050}
	mask := make([]bool, 12)
	full := []Candidate{
		{Name: "_one", Member: "a.obj", Code: one, Mask: mask},
		{Name: "_two", Member: "b.obj", Code: two, Mask: mask},
		{Name: "_alias", Member: "c.obj", Code: two, Mask: mask},
	}
	var stored []Candidate
	for _, c := range full {
		stored = append(stored, Candidate{Name: c.Name, Member: c.Member, Length: 12, Sum: sumOf(c.Code, mask, nil), Mask: mask})
	}
	want := Match(starts, windowOf(prog), full)
	got := Match(starts, windowOf(prog), stored)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("from stores %v\nfrom the library %v", got.Lines, want.Lines)
	}
	if rows := rowsOf(got); rows[0x1010] != "_one" {
		t.Fatalf("rows = %v, lines = %v", rows, got.Lines)
	}
}
