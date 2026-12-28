package x86gate

import (
	"testing"

	"reddington/internal/adapters/x86/distance"
)

// Functions whose instructions differ alike are one group, whatever their sizes are: the size is the code's length,
// which a rewrite of the instructions does not choose.
func TestFaultsAreGroupedWithoutTheirSizes(t *testing.T) {
	for left, want := range map[string]string{
		"order":                      "order",
		"order; size+2":              "order",
		"registers; size-4":          "registers",
		"-inc r32; +ret":             "-inc r32; +ret",
		"-inc r32; +ret; size+12":    "-inc r32; +ret",
		"-2x mov r32 r32; size-1":    "-2x mov r32 r32",
		"-inc r32; and 3 more":       "-inc r32; and 3 more",
		"-inc r32; +size+3x ret r32": "-inc r32; +size+3x ret r32",
		"; size+2":                   "; size+2",
	} {
		if got := faultOf(left); got != want {
			t.Errorf("%q: %q, want %q", left, got, want)
		}
	}
}

// What the search really says of code with the target's instructions and another length is grouped with the code that
// has them in another order: that is the fault, and the length is not.
func TestALengthOnlyDifferenceIsGroupedAsWhatTheSearchSaysOfIt(t *testing.T) {
	for _, gap := range []int{-6, 2, 4} {
		left := distance.Against{Code: &distance.Code{}, Target: &distance.Code{}, Gap: gap}.Left()
		if got := faultOf(left); got != "order" {
			t.Errorf("gap %d: left %q grouped as %q, want order", gap, left, got)
		}
	}
}

// faults.csv holds one row for the functions that differ alike, with the addresses of all of them.
func TestFaultTableHoldsOneRowForEachGroup(t *testing.T) {
	faults := map[string][]string{}
	for _, f := range []struct{ left, address string }{
		{"order; size+2", "0x00401000"}, {"order", "0x00402000"}, {"order; size-6", "0x00403000"},
		{"-inc r32; +ret", "0x00404000"}, {"-inc r32; +ret; size+1", "0x00405000"},
	} {
		fault := faultOf(f.left)
		faults[fault] = append(faults[fault], f.address)
	}
	want := "count,fault,addresses\n3,order,0x00401000 0x00402000 0x00403000\n" +
		"2,-inc r32; +ret,0x00404000 0x00405000\n"
	if got := faultTable(faults); got != want {
		t.Errorf("faults.csv\n%s\nwant\n%s", got, want)
	}
}
