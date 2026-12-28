package gate

import (
	"fmt"
	"reflect"
	"testing"
)

func TestSuggestionsAreSortedAndAConflictIsNotAnAddress(t *testing.T) {
	s := &Suggestions{}
	s.add("b", 0x402000)
	s.add("a", 0x401000)
	s.add("a", 0x401000)
	s.add("c", 0x403000)
	s.add("c", 0x404000)
	s.add("", 0x405000)
	want := []string{"SUGGEST a 0x00401000", "SUGGEST b 0x00402000",
		"SUGGEST-CONFLICT c: the references disagree about its address"}
	if got := s.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q", got)
	}
}

func TestNoCollectorCollectsNothing(t *testing.T) {
	var s *Suggestions
	s.add("a", 1)
	if s.Lines() != nil {
		t.Fatal("a nil collector returned lines")
	}
}

// A run with a name missing from the map stays DIFFERENT and suggests the address the target holds.
func TestAMissingSymbolIsSuggestedAndStaysMasked(t *testing.T) {
	s := &Suggestions{}
	r := symbolResolver{explicit: map[string]uint32{baseName: tBaseAt}, suggest: s}
	img, target := targetImage(t, dtorBytes, nil)
	v, err := compare(inlineObject(communalSeg(dtorName, dtorBytes)), inlineFunction(), img, target, 0, r)
	if err != nil || v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	want := []string{fmt.Sprintf("SUGGEST %s 0x%08x", dtorName, tDtorAt)}
	if got := s.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}
