package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/permute"
)

func TestASearchBeyondFurthestSaysItTriedNothing(t *testing.T) {
	o := permute.Options{Furthest: 40}
	got := notSearched(permute.Result{First: 52.5, Best: 52.5}, o, 0)
	if !strings.Contains(got, "not searched") || !strings.Contains(got, "52.5") || !strings.Contains(got, "--furthest 40") {
		t.Fatalf("message %q", got)
	}
}

func TestASearchThatRanSaysNothingOfFurthest(t *testing.T) {
	o := permute.Options{Furthest: 40}
	cases := map[string]struct {
		res   permute.Result
		depth int
	}{
		"at the limit":      {permute.Result{First: 40, Best: 31}, 0},
		"within the limit":  {permute.Result{First: 12, Best: 12}, 0},
		"found equal":       {permute.Result{First: 90, Found: true}, 0},
		"a search by depth": {permute.Result{First: 90, Best: 90}, 2},
	}
	for name, c := range cases {
		if got := notSearched(c.res, o, c.depth); got != "" {
			t.Errorf("%s: message %q", name, got)
		}
	}
}
