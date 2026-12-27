package distance

import (
	"strings"
	"testing"
)

func TestLeftNamesADifferenceInLength(t *testing.T) {
	if got := (Against{Code: &Code{}, Target: &Code{}, Gap: 3}).Left(); !strings.HasSuffix(got, "; size+3") {
		t.Errorf("left %q", got)
	}
}
