package openlist

import (
	"strings"
	"testing"
)

// The form of a start list is decided by its first address line, never by a colon in a comment: a real 32-bit list has one in
// its header ("# Function starts of X.EXE from a Ghidra headless analysis: one per line").
func TestReadStartsTakesA32BitListWithAColonInAComment(t *testing.T) {
	list := "# Function starts of WIDGET.EXE: from Ghidra\n# note: addresses are virtual\n\n0x00401000\n0x00410000\n"
	got, err := ReadStarts(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (Start{Address: 0x401000, Program: true}) || got[1].Address != 0x410000 || got[1].Segmented {
		t.Fatalf("starts = %+v", got)
	}
}

func TestReadStartsTakesASegmentedListWithAColonInAComment(t *testing.T) {
	list := "# Starts of G.EXE: segment:offset\n\n1:0010\n0x2:0x0020\n"
	got, err := ReadStarts(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Segmented || got[0].Address != seg(1, 0x10) || got[1].Address != seg(2, 0x20) {
		t.Fatalf("starts = %+v", got)
	}
}

func TestReadStartsStillRefusesAListThatMixesTheTwoForms(t *testing.T) {
	for _, list := range []string{"# a: b\n1:0010\n0x00401000\n", "# a: b\n0x00401000\n1:0010\n"} {
		if _, err := ReadStarts(strings.NewReader(list)); err == nil {
			t.Errorf("a mixed list was accepted: %q", list)
		}
	}
}
