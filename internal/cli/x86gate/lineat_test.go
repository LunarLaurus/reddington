package x86gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
)

// The compiler counts the header the search writes above the source; the search's lines do not.
func TestLineAtLeavesTheHeaderOut(t *testing.T) {
	at := lineAt([]object.Line{{Offset: 0, Line: 3}, {Offset: 6, Line: 5}})
	if at(0) != 2 || at(5) != 2 || at(6) != 4 || at(40) != 4 {
		t.Errorf("lines %d %d %d %d", at(0), at(5), at(6), at(40))
	}
	if lineAt(nil) != nil {
		t.Error("no line numbers, no guide")
	}
}
